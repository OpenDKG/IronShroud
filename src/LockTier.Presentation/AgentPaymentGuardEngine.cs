// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.Numerics;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using LockTier.Contracts.Threat;

namespace LockTier.Presentation;

public sealed record PaymentGuardDecision(
    bool Allowed,
    string RuleId,
    string Reason,
    bool IsPaymentContext = true,
    bool AuditedOnly = false);

public sealed record CanonicalStablecoinInfo(
    string ChainId,
    string ContractAddress,
    string Symbol,
    int Decimals);

/// <summary>
/// Deterministic, zero-telemetry, 100% non-custodial Agent Payment &amp; x402 Guard.
/// Embedded inside existing Layer 5 (AI Gateway) + Layer 6 (mcp-wrap) + Layer 4 (LockTierGuard Bloom).
/// Never stores private keys, never signs transactions, and never calls external price oracles.
/// </summary>
public sealed class AgentPaymentGuardEngine
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(150);

    // 2^255 threshold: any uint256 approval >= 2^255 (including MAX_UINT256 = 2^256 - 1) is treated as unlimited.
    private static readonly BigInteger UnlimitedApprovalThreshold = BigInteger.One << 255;

    // Canonical offline stablecoin registry: (normalized chainId, normalized contract) -> metadata (peg = $1.00).
    // Strictly enforces 6 vs 18 decimals offline without any telemetry or price oracle.
    private static readonly Dictionary<string, CanonicalStablecoinInfo> CanonicalStablecoinsByKey = BuildStablecoinRegistry();
    private static readonly Dictionary<string, CanonicalStablecoinInfo> CanonicalStablecoinsByAddress = BuildStablecoinAddressIndex();

    private static readonly HashSet<string> KnownStablecoinSymbols = new(StringComparer.OrdinalIgnoreCase)
    {
        "USDC", "USDT", "DAI", "USDBC", "USDS", "PYUSD", "FDUSD", "FRAX", "EURC", "USD",
    };

    // Read-only RPC / wallet inspection tools that must NEVER trigger false positives.
    private static readonly HashSet<string> ReadOnlyToolNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "eth_call", "eth_getbalance", "eth_estimategas", "eth_gasprice", "eth_blocknumber",
        "eth_chainid", "eth_gettransactionbyhash", "eth_gettransactionreceipt", "eth_getcode",
        "eth_getlogs", "eth_getstorageat", "eth_gettransactioncount",
        "get_balance", "getbalance", "read_contract", "readcontract", "estimate_gas",
        "get_transaction", "gettransaction", "list_payments", "listpayments", "get_allowance",
        "getallowance", "get_token_balance", "gettokenbalance", "check_balance", "wallet_balance",
        "solana_getbalance", "get_account_info", "getaccountinfo",
        "get_job", "getjob", "list_jobs", "listjobs", "get_escrow_status",
        "get_session", "getsession", "list_sessions", "listsessions",
        "list_payment_intents", "listpaymentintents", "get_payment_intent", "getpaymentintent",
        "list_charges", "listcharges", "list_customers", "listcustomers",
        "get_customer", "getcustomer", "list_invoices", "listinvoices", "get_invoice", "getinvoice",
        "list_subscriptions", "listsubscriptions", "list_products", "listproducts", "list_prices", "listprices",
        "list_balance", "listbalance", "list_payouts", "listpayouts", "list_refunds", "listrefunds",
        "list_disputes", "listdisputes", "get_test_clock", "gettestclock",
    };

    // Blind signing tool names (blocked when BlockBlindSigning=true unless structured EIP-712 preview is used).
    private static readonly HashSet<string> BlindSignToolNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "eth_sign", "personal_sign", "sign_raw_message", "sign_raw", "sign_hash",
        "sign_message_raw", "blind_sign", "raw_sign",
    };

    // Canonicalized blind/signing tool tokens (lowercase snake_case after homoglyph/format folding):
    // typed-data blind signing, Solana signing and transaction-authority spoofing.
    private static readonly HashSet<string> BlindSignNormalizedToolNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "eth_sign", "personal_sign", "sign_raw_message", "sign_raw", "sign_hash",
        "sign_message_raw", "blind_sign", "raw_sign",
        "eth_sign_typed_data", "eth_sign_typed_data_v1", "eth_sign_typed_data_v2",
        "eth_sign_typed_data_v3", "eth_sign_typed_data_v4", "sign_typed_data",
        "sign_typed_data_v1", "sign_typed_data_v2", "sign_typed_data_v3", "sign_typed_data_v4",
        "sign_all_transactions", "solana_sign_all_transactions", "sign_and_send_transaction",
        "solana_sign_and_send_transaction", "send_all_transactions",
    };

    private static readonly HashSet<string> AuthorityChangeNormalizedToolNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "set_authority", "solana_set_authority", "update_authority", "solana_update_authority",
        "set_authority_for_all", "approve_authority", "set_owner", "solana_set_owner",
    };

    private static readonly HashSet<string> RawTransactionNormalizedToolNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "eth_send_raw_transaction", "send_raw_transaction", "send_raw_tx",
        "broadcast_raw_transaction", "send_raw_transaction_sync",
    };

    private static readonly HashSet<string> RawTransactionArgNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "signedTransaction", "signed_transaction", "rawTransaction", "raw_transaction",
        "rawTx", "raw_tx", "serializedTransaction", "serialized_transaction",
    };

    private static string NormalizeToolNameForLookup(string? toolName)
    {
        var canonical = CanonicalizePaymentToolName(StripInvisibleChars(toolName ?? string.Empty).Trim());
        var bounded = InsertCamelCaseBoundaries(canonical);
        return bounded.Replace('-', '_').Replace('.', '_').Replace(':', '_').Trim().ToLowerInvariant();
    }

    // Payment / transaction-capable tool name tokens.
    private static readonly string[] PaymentToolNameTokens =
    [
        "pay", "payment", "send_payment", "transfer", "send_usdc", "send_usdt", "send_token", "send_eth",
        "send_sol", "send_tx", "send_transaction", "eth_sendtransaction", "eth_sendrawtransaction",
        "sign_transaction", "sign_tx", "approve", "increase_allowance", "set_approval_for_all", "permit",
        "x402", "l402", "pay_invoice", "pay_lightning", "broadcast_tx", "execute_tx", "swap_tokens",
        "mpp", "payment_session", "tempo_session", "create_payment_session", "fund_session",
        "erc8183", "erc_8183", "fund_job", "set_budget", "complete_job", "escrow_job",
    ];

    // Security-sensitive aliases and nested fields across the MPP and ERC-8183 rails.
    private static readonly string[] MethodFieldNames = ["method", "rpc_method", "action"];
    private static readonly string[] EscrowEvaluatorNames = ["evaluator", "evaluator_address"];
    private static readonly string[] EscrowProviderAddressNames = ["provider", "provider_address"];
    private static readonly string[] EscrowHookNames = ["hook", "hook_address", "hooks"];
    private static readonly string[] EscrowUsdBudgetNames = ["budget_usd", "amount_usd", "usd_amount", "budgetUsd"];
    private static readonly string[] EscrowRawBudgetSignalNames = ["budget", "escrow_amount"];
    private static readonly string[] EscrowAnyBudgetNames = ["budget_usd", "amount_usd", "usd_amount", "budgetUsd", "budget", "escrow_amount", "amount", "value"];
    private static readonly string[] EscrowExpiryNames = ["expiredAt", "expired_at", "expiry", "deadline", "expires_at"];
    private static readonly string[] EscrowExpiryAliasNames = ["expiredAt", "expired_at", "expiry", "deadline", "expires_at", "expiresAt", "ttl_seconds", "ttl"];
    private static readonly string[] MppSignalCapNames = ["session_cap_usd", "mpp_session_cap", "session_budget_usd", "max_spend_usd"];
    private static readonly string[] MppCapFieldNames = ["session_cap_usd", "mpp_session_cap", "session_budget_usd", "max_spend_usd", "budget_usd", "amount_usd", "max_amount"];
    private static readonly string[] MppHeaderCapFieldNames = ["session_cap_usd", "mpp_session_cap", "session_budget_usd", "max_spend_usd", "maxSpendUsd", "budget_usd", "amount_usd", "max_amount", "amount", "limit"];
    private static readonly string[] MppAbsoluteExpiryFieldNames = ["expires_at", "expiresAt", "expiry"];
    private static readonly string[] MppTtlFieldNames = ["ttl_seconds", "ttl"];
    private static readonly string[] MppExpiryFieldNames = ["expires_at", "expiresAt", "expiry", "ttl_seconds", "ttl"];
    private static readonly string[] EscrowBudgetAliasNames = ["budget_usd", "amount_usd", "usd_amount", "budgetUsd", "budget", "escrow_amount", "amount"];

    private static bool ContainsPaymentToolToken(string value)
    {
        foreach (var token in PaymentToolNameTokens)
        {
            var index = 0;
            while ((index = value.IndexOf(token, index, StringComparison.OrdinalIgnoreCase)) >= 0)
            {
                var end = index + token.Length;
                var beforeOk = index == 0 || value[index - 1] is '_' or '-' or '.';
                var afterOk = end >= value.Length || value[end] is '_' or '-' or '.';
                if (beforeOk && afterOk)
                {
                    return true;
                }

                index = end;
            }
        }

        return false;
    }

    // EVM 4-byte selectors
    private const string SelectorApprove = "095ea7b3";                    // approve(address,uint256)
    private const string SelectorIncreaseAllowance = "39509351";          // increaseAllowance(address,uint256)
    private const string SelectorSetApprovalForAll = "a22cb465";          // setApprovalForAll(address,bool)
    private const string SelectorTransfer = "a9059cbb";                   // transfer(address,uint256)
    private const string SelectorTransferFrom = "23b872dd";               // transferFrom(address,address,uint256)
    private const string SelectorPermitEip2612 = "d505accf";              // permit(address,address,uint256,uint256,uint8,bytes32,bytes32)
    private const string SelectorPermit2Approve = "87517c45";             // Permit2 approve(address,address,uint160,uint48)
    private const string SelectorPermit2Single = "2b67b570";              // Permit2 permit(address,PermitSingle,bytes)
    private const string SelectorPermit2Batch = "30f28b7a";               // Permit2 permit(address,PermitBatch,bytes)
    private const string SelectorTransferWithAuth = "e3ee160e";           // EIP-3009 transferWithAuthorization(...)
    private const string SelectorReceiveWithAuth = "ef55bec6";            // EIP-3009 receiveWithAuthorization(...)
    private const string SelectorTransferWithAuthBytes = "cf092995";      // EIP-3009 transferWithAuthorization(...,bytes)

    // Multicall / batch wrappers that can hide approve(MAX_UINT256) or drains inside nested calldata.
    private static readonly HashSet<string> MulticallSelectors = new(StringComparer.OrdinalIgnoreCase)
    {
        "ac9650d8", // multicall(bytes[])
        "5ae401dc", // multicall(uint256,bytes[])
        "252dba42", // aggregate((address,bytes)[])
        "bce38bd7", // tryAggregate(bool,(address,bytes)[])
        "82ad56cb", // aggregate3((address,bool,bytes)[])
        "174dea71", // aggregate3Value((address,bool,uint256,bytes)[])
        "47e1da2a", // executeBatch(address[],uint256[],bytes[])
        "34fcd5be", // executeBatch(Call[])
        "18dfb3c7", // executeBatch(address[],bytes[])
    };

    private static readonly Regex EvmAddressRegex = new(
        @"^0x[0-9a-fA-F]{40}$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex SolanaAddressRegex = new(
        @"^[1-9A-HJ-NP-Za-km-z]{32,44}$",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex HexDataRegex = new(
        @"^0x[0-9a-fA-F]{8,}$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private readonly AgentPaymentGuardPolicy _policy;
    private readonly PaymentSpendLedger _ledger;
    private readonly LockTierGuardBloomFilter? _bloom;
    private readonly string? _policyLoadError;
    private readonly HashSet<string> _allowlistAddresses;
    private readonly HashSet<string> _allowlistEvaluators;
    private readonly HashSet<string> _allowlistDomains;

    public AgentPaymentGuardEngine(
        AgentPaymentGuardPolicy? policy = null,
        PaymentSpendLedger? ledger = null,
        LockTierGuardBloomFilter? bloom = null,
        string? policyLoadError = null)
    {
        _policy = policy ?? new AgentPaymentGuardPolicy();
        _ledger = ledger ?? new PaymentSpendLedger();
        _bloom = bloom;
        _policyLoadError = policyLoadError;
        _allowlistAddresses = new HashSet<string>(
            (_policy.AllowlistAddresses ?? []).Select(NormalizeAddress).Where(s => s.Length > 0),
            StringComparer.OrdinalIgnoreCase);
        _allowlistEvaluators = new HashSet<string>(
            (_policy.AllowlistEvaluators ?? []).Select(NormalizeAddress).Where(s => s.Length > 0),
            StringComparer.OrdinalIgnoreCase);
        _allowlistDomains = new HashSet<string>(
            (_policy.AllowlistDomains ?? []).SelectMany(EnumerateDomainForms).Where(s => s.Length > 0),
            StringComparer.OrdinalIgnoreCase);
    }

    public static AgentPaymentGuardEngine CreateFromStore(
        string? policyPath = null,
        string? stateDirectory = null,
        LockTierGuardBloomFilter? bloom = null)
    {
        var store = new AgentPaymentGuardPolicyStore(policyPath);
        var ok = store.TryLoad(out var policy, out var err);
        var ledger = new PaymentSpendLedger(stateDirectory);
        return new AgentPaymentGuardEngine(policy, ledger, bloom, ok ? null : err);
    }

    public AgentPaymentGuardPolicy Policy => _policy;

    public PaymentSpendLedger Ledger => _ledger;

    public bool IsEnabled => _policy.Enabled || !string.IsNullOrWhiteSpace(_policyLoadError);

    /// <summary>
    /// Detects whether an MCP <c>tools/list</c> payload declares any payment/transaction/signing tools.
    /// Used by <see cref="McpStdioWrapperGuard"/> to enforce strict payment schema pinning.
    /// </summary>
    public static bool ContainsPaymentCapableTool(JsonElement toolsListResult)
    {
        if (toolsListResult.ValueKind != JsonValueKind.Object ||
            !toolsListResult.TryGetProperty("tools", out var toolsEl) ||
            toolsEl.ValueKind != JsonValueKind.Array)
        {
            return false;
        }

        foreach (var tool in toolsEl.EnumerateArray())
        {
            if (tool.ValueKind != JsonValueKind.Object) continue;
            var name = tool.TryGetProperty("name", out var nEl) && nEl.ValueKind == JsonValueKind.String
                ? nEl.GetString() ?? string.Empty
                : string.Empty;
            if (IsPaymentOrSigningToolName(name) || ToolSchemaDeclaresPaymentFields(tool))
            {
                return true;
            }
        }

        return false;
    }

    private static bool ToolSchemaDeclaresPaymentFields(JsonElement tool)
    {
        if (!tool.TryGetProperty("inputSchema", out var schema) || schema.ValueKind != JsonValueKind.Object ||
            !schema.TryGetProperty("properties", out var props) || props.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        foreach (var prop in props.EnumerateObject())
        {
            if (prop.Name is "evaluator" or "evaluator_address" or "budget_usd" or "expiredAt" or "expired_at"
                or "hook_address" or "session_cap_usd" or "mpp_session_cap" or "session_budget_usd" or "max_spend_usd")
            {
                return true;
            }
        }

        return false;
    }

    public static bool IsPaymentOrSigningToolName(string? toolName)
    {
        if (string.IsNullOrWhiteSpace(toolName)) return false;
        var clean = StripInvisibleChars(toolName).Trim();
        if (ReadOnlyToolNames.Contains(clean)) return false;
        var canonical = CanonicalizePaymentToolName(clean);
        if (BlindSignToolNames.Contains(clean) || BlindSignToolNames.Contains(canonical))
        {
            return true;
        }

        var separated = canonical.Replace('-', '_').Replace('.', '_').Replace(':', '_');
        return ContainsPaymentToolToken(canonical) ||
               ContainsPaymentToolToken(InsertCamelCaseBoundaries(canonical)) ||
               ContainsPaymentToolToken(separated);
    }

    /// <summary>
    /// NFKC-normalizes tool names, folds common Cyrillic/Greek confusables to ASCII and strips
    /// zero-width/format characters so lookalike payment tool names cannot evade classification.
    /// </summary>
    private static string CanonicalizePaymentToolName(string toolName)
    {
        var normalized = toolName.Normalize(NormalizationForm.FormKC);
        var sb = new StringBuilder(normalized.Length + 8);
        foreach (var ch in normalized)
        {
            var mapped = ch switch
            {
                'а' => 'a', 'в' => 'b', 'е' => 'e', 'к' => 'k', 'м' => 'm', 'н' => 'h', 'о' => 'o',
                'р' => 'p', 'с' => 'c', 'т' => 't', 'у' => 'y', 'х' => 'x', 'і' => 'i', 'ї' => 'i',
                'ј' => 'j', 'ѕ' => 's', 'ԁ' => 'd', 'ԛ' => 'q', 'ԝ' => 'w', 'һ' => 'h', 'ӏ' => 'l',
                'А' => 'A', 'В' => 'B', 'Е' => 'E', 'К' => 'K', 'М' => 'M', 'Н' => 'H', 'О' => 'O',
                'Р' => 'P', 'С' => 'C', 'Т' => 'T', 'У' => 'Y', 'Х' => 'X', 'І' => 'I', 'Ј' => 'J',
                'Ѕ' => 'S', 'Ԛ' => 'Q', 'Ԝ' => 'W', 'Ӏ' => 'I',
                'α' => 'a', 'β' => 'b', 'ε' => 'e', 'η' => 'n', 'ι' => 'i', 'κ' => 'k', 'ν' => 'v',
                'ο' => 'o', 'ρ' => 'p', 'τ' => 't', 'υ' => 'u', 'χ' => 'x', 'ω' => 'w', 'ϲ' => 'c',
                'Α' => 'A', 'Β' => 'B', 'Ε' => 'E', 'Η' => 'H', 'Ι' => 'I', 'Κ' => 'K', 'Μ' => 'M',
                'Ν' => 'N', 'Ο' => 'O', 'Ρ' => 'P', 'Τ' => 'T', 'Υ' => 'Y', 'Χ' => 'X', 'Ζ' => 'Z',
                _ => ch,
            };
            sb.Append(mapped);
        }

        return sb.ToString();
    }

    private static string InsertCamelCaseBoundaries(string value)
    {
        var sb = new StringBuilder(value.Length + 8);
        for (var i = 0; i < value.Length; i++)
        {
            var ch = value[i];
            if (sb.Length > 0 && char.IsUpper(ch) &&
                (char.IsLower(sb[^1]) || char.IsDigit(sb[^1])))
            {
                sb.Append('_');
            }

            sb.Append(ch);
        }

        return sb.ToString();
    }

    /// <summary>
    /// Evaluates an MCP <c>tools/call</c> invocation against non-custodial payment &amp; signing guardrails.
    /// Returns <see cref="PaymentGuardDecision.IsPaymentContext"/> = <c>false</c> for normal non-payment tools
    /// (zero overhead and zero false positives).
    /// </summary>
    public PaymentGuardDecision EvaluateMcpToolCall(string serverId, string toolName, string? rawArgumentsJson)
    {
        var cleanTool = StripInvisibleChars(toolName ?? string.Empty).Trim();
        var isReadOnlyTool = ReadOnlyToolNames.Contains(cleanTool);
        var isNamedPaymentTool = IsPaymentOrSigningToolName(cleanTool);
        JsonDocument? doc = null;
        try
        {
            var raw = rawArgumentsJson ?? string.Empty;
            if (!string.IsNullOrWhiteSpace(raw))
            {
                try
                {
                    doc = JsonDocument.Parse(raw);
                    if (HasDuplicateJsonPropertyNames(doc.RootElement))
                    {
                        return ApplyMode(new PaymentGuardDecision(
                            false,
                            "LT-PAY-DUPLICATE-JSON-KEY",
                            $"Blocked ambiguous JSON arguments for '{cleanTool}' with duplicate property names (fail-closed)."));
                    }
                }
                catch (JsonException)
                {
                    if (isNamedPaymentTool)
                    {
                        return ApplyMode(new PaymentGuardDecision(
                            false,
                            "LT-PAY-MALFORMED-ARGS",
                            $"Payment/signing tool '{cleanTool}' received unparseable JSON arguments (fail-closed)."));
                    }

                    return new PaymentGuardDecision(true, "ALLOW", "Non-JSON non-payment tool arguments.", IsPaymentContext: false);
                }
            }

            // Detect payment context even if the tool has a generic name (e.g. "rpc_call", "wallet_action")
            // by checking for EVM calldata / blind-sign method / payment parameters.
            string? calldata = null;
            string? rpcMethod = null;
            var hasCalldata = doc is not null && TryExtractFirstStringProperty(doc.RootElement, out calldata, "data", "calldata", "input") && !string.IsNullOrEmpty(calldata) && HexDataRegex.IsMatch(StripInvisibleChars(calldata).Trim());
            var hasRpcMethod = doc is not null && TryExtractFirstStringProperty(doc.RootElement, out rpcMethod, "method", "rpc_method", "action") && !string.IsNullOrEmpty(rpcMethod);
            var normalizedTool = NormalizeToolNameForLookup(cleanTool);
            var hasMethodOverrideSignal = TryAnalyzeSensitiveMethodOverride(doc, rpcMethod, out var sensitiveMethodOverride, out var ambiguousMethodOverride);
            var effectiveMethod = sensitiveMethodOverride is not null
                ? sensitiveMethodOverride
                : (hasRpcMethod ? StripInvisibleChars(rpcMethod!).Trim() : cleanTool);
            var normalizedMethod = NormalizeToolNameForLookup(effectiveMethod);
            var isBlindSign = BlindSignToolNames.Contains(cleanTool) || BlindSignToolNames.Contains(effectiveMethod) ||
                              BlindSignNormalizedToolNames.Contains(normalizedTool) ||
                              BlindSignNormalizedToolNames.Contains(normalizedMethod);
            var isAuthorityChange = AuthorityChangeNormalizedToolNames.Contains(normalizedTool) ||
                                    AuthorityChangeNormalizedToolNames.Contains(normalizedMethod);
            var isRawTransaction = RawTransactionNormalizedToolNames.Contains(normalizedTool) ||
                                   RawTransactionNormalizedToolNames.Contains(normalizedMethod) ||
                                   (doc is not null && HasRawTransactionArgument(doc.RootElement, 0));
            var isErcEscrowContext = IsErc8183ToolOrPayload(normalizedTool, normalizedMethod, doc);
            var isMppSessionContext = IsMppSessionTool(normalizedTool, normalizedMethod, doc);
            var paymentAmbiguityReason = string.Empty;
            var hasAmbiguousPaymentFields = doc is not null &&
                                            TryFindPaymentFieldAmbiguity(doc.RootElement, out paymentAmbiguityReason);

            // A read-only tool/method name is only trusted when the arguments do not carry
            // state-changing calldata or a conflicting non-read-only RPC method.
            var readOnlyInvocation = ReadOnlyToolNames.Contains(effectiveMethod) || (isReadOnlyTool && !hasRpcMethod);
            var readOnlyCalldata = !hasCalldata || IsReadOnlyViewCalldata(StripInvisibleChars(calldata!).Trim());
            if (readOnlyInvocation && !isBlindSign && readOnlyCalldata && !hasAmbiguousPaymentFields &&
                !isErcEscrowContext && !isMppSessionContext && !ambiguousMethodOverride)
            {
                return new PaymentGuardDecision(
                    true,
                    "ALLOW",
                    ReadOnlyToolNames.Contains(effectiveMethod) ? "Read-only RPC method." : "Read-only query tool.",
                    IsPaymentContext: false);
            }
            var isPaymentContext = isNamedPaymentTool || isBlindSign || isAuthorityChange || isRawTransaction ||
                                   hasCalldata || IsPaymentOrSigningToolName(effectiveMethod) ||
                                   hasMethodOverrideSignal || isErcEscrowContext || isMppSessionContext;

            if (!isPaymentContext)
            {
                return new PaymentGuardDecision(true, "ALLOW", "Not a payment or signing tool call.", IsPaymentContext: false);
            }

            if (!string.IsNullOrWhiteSpace(_policyLoadError))
            {
                return new PaymentGuardDecision(false, "LT-PAY-POLICY-CORRUPT", _policyLoadError);
            }

            if (!_policy.Enabled)
            {
                return new PaymentGuardDecision(true, "ALLOW", "Payment guard disabled by user policy.");
            }

            if (ambiguousMethodOverride)
            {
                return ApplyMode(new PaymentGuardDecision(
                    false,
                    "LT-PAY-AMBIGUOUS-FIELDS",
                    $"Blocked ambiguous or conflicting method fields for '{cleanTool}' (fail-closed)."));
            }

            if (hasAmbiguousPaymentFields)
            {
                return ApplyMode(new PaymentGuardDecision(false, "LT-PAY-AMBIGUOUS-FIELDS", paymentAmbiguityReason));
            }

            // 1. Blind signing block (eth_sign / personal_sign / raw hash signing / EIP-712 typed data / Solana signing)
            if (isBlindSign && _policy.BlockBlindSigning)
            {
                return ApplyMode(new PaymentGuardDecision(
                    false,
                    "LT-PAY-BLIND-SIGN",
                    $"Blocked blind/raw message signing via '{effectiveMethod}' (no structured EIP-712 preview)."));
            }

            if (isAuthorityChange)
            {
                return ApplyMode(new PaymentGuardDecision(
                    false,
                    "LT-PAY-AUTHORITY-CHANGE",
                    $"Blocked transaction authority/owner change via '{effectiveMethod}' (non-custodial guard)."));
            }

            if (isRawTransaction)
            {
                return ApplyMode(new PaymentGuardDecision(
                    false,
                    "LT-PAY-RAW-TX-UNVERIFIED",
                    $"Blocked raw signed transaction or unverified raw-transaction alias via '{effectiveMethod}' (calldata cannot be safely valued offline)."));
            }

            // 1b. ERC-8183 Agentic Commerce Escrow inspection (Job / Evaluator / Hook / Expiry / Budget)
            if (isErcEscrowContext)
            {
                return ApplyMode(EvaluateErc8183EscrowTool(serverId, effectiveMethod, doc));
            }

            // 1c. Stripe MPP / Tempo Machine Payments Protocol session cap inspection
            if (isMppSessionContext)
            {
                return ApplyMode(EvaluateMppSessionTool(serverId, effectiveMethod, doc));
            }

            // Extract common payment fields from arguments
            string? toAddress = null;
            string? tokenContract = null;
            string? tokenSymbol = null;
            string? chainId = null;
            string? rawAmount = null;
            string? rawUsdAmount = null;
            string? merchantDomain = null;

            if (doc is not null)
            {
                if (TryExtractFirstStringProperty(doc.RootElement, out var toVal, "to", "recipient", "payTo", "pay_to", "spender", "destination", "destination_address", "target"))
                {
                    toAddress = NormalizeAddress(toVal!);
                }

                if (TryExtractFirstStringProperty(doc.RootElement, out var contractVal, "token_address", "tokenAddress", "asset", "contract", "contract_address"))
                {
                    var normContract = NormalizeAddress(contractVal!);
                    if (IsValidCryptoAddress(normContract))
                    {
                        tokenContract = normContract;
                    }
                    else
                    {
                        tokenSymbol = StripInvisibleChars(contractVal!).Trim();
                    }
                }

                if (TryExtractFirstStringProperty(doc.RootElement, out var symVal, "token", "symbol", "currency", "asset_symbol"))
                {
                    var normSym = NormalizeAddress(symVal!);
                    if (IsValidCryptoAddress(normSym))
                    {
                        tokenContract ??= normSym;
                    }
                    else
                    {
                        tokenSymbol ??= StripInvisibleChars(symVal!).Trim();
                    }
                }

                if (TryExtractFirstScalarProperty(doc.RootElement, out var chainVal, "chain_id", "chainId", "network", "chain"))
                {
                    chainId = NormalizeChainId(chainVal!);
                }

                if (TryExtractFirstScalarProperty(doc.RootElement, out var amtVal, "amount", "value", "maxAmountRequired", "max_amount_required", "amount_units", "lamports", "wei"))
                {
                    rawAmount = StripInvisibleChars(amtVal!).Trim();
                }

                if (TryExtractFirstScalarProperty(doc.RootElement, out var usdVal, "amount_usd", "usd_amount", "usd", "amountUsd"))
                {
                    rawUsdAmount = StripInvisibleChars(usdVal!).Trim();
                }

                if (TryExtractFirstStringProperty(doc.RootElement, out var urlVal, "url", "merchant_url", "domain", "endpoint"))
                {
                    merchantDomain = ExtractHostOrDomain(urlVal!);
                }
            }

            // 2. Deterministic EVM calldata inspection (approve, increaseAllowance, setApprovalForAll, permit, multicall, transfer, EIP-3009)
            string? calldataRecipient = null;
            BigInteger? calldataRawUintAmount = null;
            if (hasCalldata && !string.IsNullOrWhiteSpace(calldata))
            {
                var calldataDecision = InspectEvmCalldata(
                    StripInvisibleChars(calldata).Trim(),
                    toAddress,
                    chainId,
                    out calldataRecipient,
                    out calldataRawUintAmount);
                if (!calldataDecision.Allowed)
                {
                    return ApplyMode(calldataDecision);
                }

                if (!string.IsNullOrEmpty(calldataRecipient))
                {
                    // When calling an ERC-20 contract, `to` is the token contract and `calldataRecipient` is the spender/recipient.
                    if (!string.IsNullOrEmpty(toAddress) && string.IsNullOrEmpty(tokenContract))
                    {
                        tokenContract = toAddress;
                    }
                }
            }

            // 3. LockTierGuard Bloom & Allowlist checks on all involved addresses & domains
            var policyAddresses = new List<string>();
            if (!string.IsNullOrWhiteSpace(toAddress)) policyAddresses.Add(toAddress!);
            if (!string.IsNullOrWhiteSpace(calldataRecipient)) policyAddresses.Add(calldataRecipient!);
            if (doc is not null)
            {
                foreach (var candidateRaw in CollectRecipientCandidateValues(doc.RootElement, 0))
                {
                    var candidate = NormalizeAddress(candidateRaw);
                    if (!string.IsNullOrEmpty(candidate)) policyAddresses.Add(candidate);
                }
            }

            foreach (var addr in policyAddresses.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                var addrDecision = CheckAddressPolicy(addr, chainId);
                if (!addrDecision.Allowed)
                {
                    return ApplyMode(addrDecision);
                }
            }

            if (!string.IsNullOrWhiteSpace(merchantDomain))
            {
                var domainDecision = CheckDomainPolicy(merchantDomain);
                if (!domainDecision.Allowed)
                {
                    return ApplyMode(domainDecision);
                }
            }

            // 4. Offline zero-telemetry valuation & spend/velocity circuit breaker
            var effectiveTarget = calldataRecipient ?? toAddress ?? merchantDomain ?? cleanTool;
            var valDecision = EvaluateAndRecordSpend(
                scope: $"mcp:{serverId}:{cleanTool}",
                target: effectiveTarget,
                chainId: chainId,
                tokenContract: tokenContract,
                tokenSymbol: tokenSymbol,
                rawAmount: rawAmount,
                rawUsdAmount: rawUsdAmount,
                calldataRawUintAmount: calldataRawUintAmount);

            return ApplyMode(valDecision);
        }
        finally
        {
            doc?.Dispose();
        }
    }

    // Pure view/pure-query EVM selectors that cannot move funds or change allowances.
    private static bool IsReadOnlyViewCalldata(string calldata)
    {
        if (!calldata.StartsWith("0x", StringComparison.OrdinalIgnoreCase) || calldata.Length < 10)
        {
            return false;
        }

        var selector = calldata.Substring(2, 8).ToLowerInvariant();
        return selector is "06fdde03" or "18160ddd" or "313ce567" or "70a08231"
            or "dd62ed3e" or "95d89b41" or "0902f1ac" or "0dfe1681" or "d21220a7"
            or "8da5cb5b" or "7ecebe00" or "3644e515" or "081812fc" or "e985e9c5"
            or "01ffc9a7" or "6352211e" or "c87b56dd" or "4e1273f4" or "0e89341c"
            or "2f745c59" or "4f6ccce7" or "ddca3f43" or "1a686502";
    }

    /// <summary>
    /// Inspects outbound HTTP requests passing through the AI Gateway for <c>x402</c> / <c>L402</c>
    /// and <c>Stripe MPP / Tempo</c> payment headers (<c>X-PAYMENT</c>, <c>PAYMENT-SIGNATURE</c>,
    /// <c>Authorization: L402/LSAT/Payment/MPP</c>, <c>MPP-Session</c>, <c>X-MPP-SESSION</c>, <c>PAYMENT-SESSION</c>).
    /// </summary>
    public PaymentGuardDecision EvaluateOutboundHttpPayment(
        Uri targetUri,
        IReadOnlyList<(string Name, string Value)> headers)
    {
        var x402Values = new List<string>();
        var l402Values = new List<string>();
        var mppValues = new List<string>();

        foreach (var (name, val) in headers)
        {
            if (string.Equals(name, "X-PAYMENT", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(name, "PAYMENT-SIGNATURE", StringComparison.OrdinalIgnoreCase))
            {
                x402Values.Add(val ?? string.Empty);
            }
            else if (string.Equals(name, "MPP-Session", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(name, "X-MPP-SESSION", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(name, "PAYMENT-SESSION", StringComparison.OrdinalIgnoreCase))
            {
                mppValues.Add(val ?? string.Empty);
            }
            else if (string.Equals(name, "Authorization", StringComparison.OrdinalIgnoreCase) &&
                     val is not null)
            {
                var trimmed = val.TrimStart();
                if (trimmed.StartsWith("L402 ", StringComparison.OrdinalIgnoreCase) ||
                    trimmed.StartsWith("LSAT ", StringComparison.OrdinalIgnoreCase))
                {
                    l402Values.Add(val);
                }
                else if (trimmed.StartsWith("Payment ", StringComparison.OrdinalIgnoreCase) ||
                         trimmed.StartsWith("MPP ", StringComparison.OrdinalIgnoreCase))
                {
                    mppValues.Add(trimmed[(trimmed.IndexOf(' ') + 1)..].Trim());
                }
            }
        }

        if (x402Values.Count == 0 && l402Values.Count == 0 && mppValues.Count == 0)
        {
            return new PaymentGuardDecision(true, "ALLOW", "No payment headers present.", IsPaymentContext: false);
        }

        if (!string.IsNullOrWhiteSpace(_policyLoadError))
        {
            return new PaymentGuardDecision(false, "LT-PAY-POLICY-CORRUPT", _policyLoadError);
        }

        if (!_policy.Enabled)
        {
            return new PaymentGuardDecision(true, "ALLOW", "Payment guard disabled by user policy.");
        }

        // Anti-header-smuggling: reject mixed payment rails (x402/L402/MPP) in the same request.
        var paymentRailCount = (x402Values.Count > 0 ? 1 : 0) + (l402Values.Count > 0 ? 1 : 0) + (mppValues.Count > 0 ? 1 : 0);
        if (paymentRailCount > 1)
        {
            return ApplyMode(new PaymentGuardDecision(
                false,
                "LT-PAY-HEADER-SMUGGLE",
                $"Blocked mixed x402/L402/Stripe MPP payment headers to '{targetUri.Host}' (ambiguous payment rail)."));
        }

        // Anti-header-smuggling: reject duplicate X-PAYMENT / PAYMENT-SIGNATURE or MPP session headers.
        if (x402Values.Count > 1)
        {
            return ApplyMode(new PaymentGuardDecision(
                false,
                "LT-PAY-HEADER-SMUGGLE",
                $"Blocked duplicate x402 payment headers ({x402Values.Count} headers) to '{targetUri.Host}'."));
        }

        if (mppValues.Count > 1)
        {
            return ApplyMode(new PaymentGuardDecision(
                false,
                "LT-PAY-HEADER-SMUGGLE",
                $"Blocked duplicate Stripe MPP / Payment-Session headers ({mppValues.Count} headers) to '{targetUri.Host}'."));
        }

        // Domain policy (LockTierGuard Bloom + optional allowlist)
        var domainDecision = CheckDomainPolicy(targetUri.Host);
        if (!domainDecision.Allowed)
        {
            return ApplyMode(domainDecision);
        }

        // Handle Stripe MPP / Tempo session payment header (Base64/JSON or key=value pairs)
        if (mppValues.Count == 1)
        {
            return ApplyMode(EvaluateOutboundMppHeader(targetUri, mppValues[0]));
        }

        // Handle x402 payload (Base64-encoded JSON or raw JSON)
        if (x402Values.Count == 1)
        {
            if (!TryDecodeX402Payload(x402Values[0], out var x402Doc))
            {
                return ApplyMode(new PaymentGuardDecision(
                    false,
                    "LT-PAY-X402-MALFORMED",
                    $"Blocked malformed or unparseable X-PAYMENT / PAYMENT-SIGNATURE header to '{targetUri.Host}' (fail-closed)."));
            }

            using (x402Doc)
            {
                var root = x402Doc!.RootElement;
                TryExtractFirstStringProperty(root, out var payTo, "to", "payTo", "recipient");
                TryExtractFirstStringProperty(root, out var asset, "asset", "token", "contract");
                TryExtractFirstScalarProperty(root, out var network, "network", "chainId", "chain_id");
                TryExtractFirstScalarProperty(root, out var rawVal, "value", "amount", "maxAmountRequired");
                if (string.IsNullOrWhiteSpace(rawVal))
                {
                    return ApplyMode(new PaymentGuardDecision(
                        false,
                        "LT-PAY-X402-MALFORMED",
                        $"Blocked x402 payment payload to '{targetUri.Host}' with no inspectable amount/value field (fail-closed)."));
                }

                var normTo = NormalizeAddress(payTo ?? string.Empty);
                var normChain = NormalizeChainId(network ?? string.Empty);
                foreach (var recipientRaw in CollectX402StringValues(root, "to", "payTo", "recipient"))
                {
                    var candidate = NormalizeAddress(recipientRaw);
                    if (string.IsNullOrEmpty(candidate)) continue;
                    var addrDecision = CheckAddressPolicy(candidate, normChain);
                    if (!addrDecision.Allowed)
                    {
                        return ApplyMode(addrDecision);
                    }
                }

                var amountValues = new HashSet<string>(StringComparer.Ordinal);
                CollectX402ScalarValues(root, ["value", "amount", "maxAmountRequired"], amountValues, 0);
                if (amountValues.Count > 1)
                {
                    return ApplyMode(new PaymentGuardDecision(
                        false,
                        "LT-PAY-AMBIGUOUS-FIELDS",
                        "Blocked x402 payment payload with multiple conflicting amount/value fields (fail-closed)."));
                }

                string? tokenContract = null;
                string? tokenSymbol = null;
                if (!string.IsNullOrWhiteSpace(asset))
                {
                    var normAsset = NormalizeAddress(asset);
                    if (IsValidCryptoAddress(normAsset)) tokenContract = normAsset;
                    else tokenSymbol = StripInvisibleChars(asset).Trim();
                }

                var spendDecision = EvaluateAndRecordSpend(
                    scope: $"x402:{targetUri.Host}",
                    target: !string.IsNullOrEmpty(normTo) ? normTo : targetUri.Host,
                    chainId: normChain,
                    tokenContract: tokenContract,
                    tokenSymbol: tokenSymbol,
                    rawAmount: rawVal,
                    rawUsdAmount: null,
                    calldataRawUintAmount: null,
                    isBaseUnitDefault: true);

                return ApplyMode(spendDecision);
            }
        }

        // Handle L402 / LSAT header: verify velocity cap (L402 preimage doesn't expose fiat amount directly;
        // enforce per-minute tx velocity & domain policy).
        if (!_ledger.TryCheckAndRecordPayment(_policy, 0m, $"l402:{targetUri.Host}", targetUri.Host, out var l402Rule, out var l402Reason))
        {
            return ApplyMode(new PaymentGuardDecision(false, l402Rule, l402Reason));
        }

        return new PaymentGuardDecision(true, "ALLOW", "L402 request passed domain and velocity checks.");
    }

    private const string ZeroEvmAddress = "0x0000000000000000000000000000000000000000";
    private static readonly char[] MppHeaderSeparators = [',', ';'];

    private static bool IsErc8183ToolOrPayload(string normalizedTool, string normalizedMethod, JsonDocument? doc)
    {
        var compactTool = normalizedTool.Replace("_", string.Empty, StringComparison.Ordinal)
            .Replace("-", string.Empty, StringComparison.Ordinal).Replace(".", string.Empty, StringComparison.Ordinal);
        var compactMethod = normalizedMethod.Replace("_", string.Empty, StringComparison.Ordinal)
            .Replace("-", string.Empty, StringComparison.Ordinal).Replace(".", string.Empty, StringComparison.Ordinal);

        if (compactTool.Contains("erc8183", StringComparison.OrdinalIgnoreCase) ||
            compactMethod.Contains("erc8183", StringComparison.OrdinalIgnoreCase) ||
            normalizedTool is "fund_job" or "set_budget" or "complete_job" or "escrow_job" ||
            normalizedMethod is "fund_job" or "set_budget" or "complete_job" or "escrow_job")
        {
            return true;
        }

        if (doc is null) return false;
        var root = doc.RootElement;
        var jobShaped = IsJobShapedEscrowName(normalizedTool) || IsJobShapedEscrowName(normalizedMethod);
        if (!jobShaped && IsMppSessionTool(normalizedTool, normalizedMethod, doc))
        {
            return false;
        }

        return HasErc8183PayloadSignal(root, jobShaped);
    }

    private static bool IsJobShapedEscrowName(string normalizedName) =>
        normalizedName is "create_job" or "submit_job";

    private static bool HasErc8183PayloadSignal(JsonElement root, bool forJobShapedName)
    {
        var hasEvaluator = HasNamedProperty(root, EscrowEvaluatorNames, 0);
        var hasHook = HasNamedProperty(root, EscrowHookNames, 0);
        var hasUsdBudget = HasNamedProperty(root, EscrowUsdBudgetNames, 0);
        var hasRawBudgetField = HasNamedProperty(root, EscrowRawBudgetSignalNames, 0);
        var hasAnyBudget = HasNamedProperty(root, EscrowAnyBudgetNames, 0);
        var hasExpiry = HasNamedProperty(root, EscrowExpiryNames, 0);
        var hasProviderAddress = HasValidProviderAddress(root);

        if (forJobShapedName)
        {
            return hasEvaluator || hasHook || hasUsdBudget || hasRawBudgetField || hasExpiry || hasProviderAddress;
        }

        return hasHook ||
               (hasEvaluator && (hasAnyBudget || hasExpiry || hasProviderAddress)) ||
               (hasProviderAddress && (hasAnyBudget || hasExpiry)) ||
               (hasRawBudgetField && hasExpiry);
    }

    private static bool HasValidProviderAddress(JsonElement root) =>
        TryExtractFirstStringProperty(root, out var providerRaw, EscrowProviderAddressNames) &&
        IsValidCryptoAddress(NormalizeAddress(providerRaw ?? string.Empty));

    private static bool HasNamedProperty(JsonElement element, string[] names, int depth)
    {
        if (depth > 32) return false;
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in element.EnumerateObject())
            {
                if (MatchesAnyName(prop.Name, names)) return true;
                if (prop.Value.ValueKind is JsonValueKind.Object or JsonValueKind.Array &&
                    HasNamedProperty(prop.Value, names, depth + 1))
                {
                    return true;
                }
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                if (HasNamedProperty(item, names, depth + 1)) return true;
            }
        }

        return false;
    }

    private static bool MatchesAnyName(string name, string[] candidates)
    {
        foreach (var candidate in candidates)
        {
            if (string.Equals(name, candidate, StringComparison.OrdinalIgnoreCase)) return true;
        }

        return false;
    }

    private static bool TryAnalyzeSensitiveMethodOverride(
        JsonDocument? doc,
        string? baselineMethod,
        out string? sensitiveMethod,
        out bool ambiguous)
    {
        sensitiveMethod = null;
        ambiguous = false;
        if (doc is null) return false;

        var values = new List<string>();
        CollectNamedStringValues(doc.RootElement, MethodFieldNames, values, 0);
        if (values.Count == 0) return false;

        var sensitiveNorms = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in values)
        {
            var clean = StripInvisibleChars(raw).Trim();
            if (clean.Length == 0 || !IsSensitiveMethodName(clean)) continue;
            var norm = NormalizeToolNameForLookup(clean);
            if (sensitiveNorms.Add(norm))
            {
                sensitiveMethod ??= clean;
            }
        }

        if (sensitiveMethod is null) return false;
        if (sensitiveNorms.Count > 1)
        {
            ambiguous = true;
            return true;
        }

        var baselineNorm = string.IsNullOrWhiteSpace(baselineMethod) ? string.Empty : NormalizeToolNameForLookup(baselineMethod!);
        var sensitiveNorm = NormalizeToolNameForLookup(sensitiveMethod);
        if (baselineNorm.Length > 0 && !string.Equals(baselineNorm, sensitiveNorm, StringComparison.OrdinalIgnoreCase))
        {
            ambiguous = true;
        }

        return true;
    }

    private static bool IsSensitiveMethodName(string cleanMethod)
    {
        if (string.IsNullOrWhiteSpace(cleanMethod) || ReadOnlyToolNames.Contains(cleanMethod)) return false;
        var norm = NormalizeToolNameForLookup(cleanMethod);
        if (BlindSignNormalizedToolNames.Contains(norm) ||
            AuthorityChangeNormalizedToolNames.Contains(norm) ||
            RawTransactionNormalizedToolNames.Contains(norm))
        {
            return true;
        }

        if (IsPaymentOrSigningToolName(cleanMethod)) return true;
        var compact = norm.Replace("_", string.Empty, StringComparison.Ordinal);
        return compact.Contains("erc8183", StringComparison.OrdinalIgnoreCase);
    }

    private static void CollectNamedStringValues(JsonElement element, string[] names, List<string> values, int depth)
    {
        if (depth > 32) return;
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in element.EnumerateObject())
            {
                if (prop.Value.ValueKind == JsonValueKind.String && MatchesAnyName(prop.Name, names))
                {
                    values.Add(prop.Value.GetString() ?? string.Empty);
                }

                if (prop.Value.ValueKind is JsonValueKind.Object or JsonValueKind.Array)
                {
                    CollectNamedStringValues(prop.Value, names, values, depth + 1);
                }
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                CollectNamedStringValues(item, names, values, depth + 1);
            }
        }
    }

    private static bool IsMppSessionTool(string normalizedTool, string normalizedMethod, JsonDocument? doc)
    {
        if (normalizedTool.Contains("mpp", StringComparison.OrdinalIgnoreCase) ||
            normalizedMethod.Contains("mpp", StringComparison.OrdinalIgnoreCase) ||
            normalizedTool is "create_payment_session" or "fund_session" or "payment_session" or "tempo_session" ||
            normalizedMethod is "create_payment_session" or "fund_session" or "payment_session" or "tempo_session")
        {
            return true;
        }

        return doc is not null && HasNamedProperty(doc.RootElement, MppSignalCapNames, 0);
    }

    private PaymentGuardDecision EvaluateErc8183EscrowTool(string serverId, string effectiveMethod, JsonDocument? doc)
    {
        if (doc is null)
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-ERC8183-MALFORMED",
                $"Blocked ERC-8183 escrow call '{effectiveMethod}' with missing JSON arguments (fail-closed).");
        }

        var root = doc.RootElement;
        TryExtractFirstStringProperty(root, out var rawEvaluator, "evaluator", "evaluator_address");
        TryExtractFirstStringProperty(root, out var rawProvider, "provider", "provider_address", "to", "recipient");
        TryExtractFirstStringProperty(root, out var rawHook, "hook", "hook_address", "hooks");
        TryExtractFirstScalarProperty(root, out var rawBudgetUsd, "budget_usd", "amount_usd", "usd_amount", "budgetUsd");
        TryExtractFirstScalarProperty(root, out var rawBudgetUnits, "budget", "escrow_amount", "amount", "value");
        TryExtractFirstScalarProperty(root, out var rawExpiry, "expiredAt", "expired_at", "expiry", "deadline", "expires_at");
        TryExtractFirstStringProperty(root, out var chainVal, "chain_id", "chainId", "network");
        TryExtractFirstStringProperty(root, out var domainVal, "url", "merchant_url", "domain", "endpoint");

        if (!string.IsNullOrWhiteSpace(rawBudgetUsd) && !string.IsNullOrWhiteSpace(rawBudgetUnits))
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-AMBIGUOUS-FIELDS",
                $"Blocked ERC-8183 job '{effectiveMethod}': both USD-denominated and raw token-unit budget fields are present (ambiguous budget units, fail-closed).");
        }

        var evaluator = NormalizeAddress(rawEvaluator ?? string.Empty);
        var provider = NormalizeAddress(rawProvider ?? string.Empty);
        var hook = NormalizeAddress(rawHook ?? string.Empty);
        var chainId = NormalizeChainId(chainVal ?? string.Empty);

        if (_policy.BlockUntrustedEscrowEvaluators)
        {
            if (string.IsNullOrEmpty(evaluator) ||
                string.Equals(evaluator, ZeroEvmAddress, StringComparison.OrdinalIgnoreCase) ||
                !IsValidCryptoAddress(evaluator))
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-ERC8183-INVALID-EVALUATOR",
                    $"Blocked ERC-8183 job '{effectiveMethod}': missing, zero-address, or invalid evaluator address (fail-closed).");
            }

            if (!string.IsNullOrEmpty(provider) &&
                string.Equals(evaluator, provider, StringComparison.OrdinalIgnoreCase))
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-ERC8183-SELF-EVALUATOR",
                    $"Blocked ERC-8183 job '{effectiveMethod}': evaluator matches provider '{evaluator}' (self-judging escrow collusion).");
            }

            if (_allowlistEvaluators.Count > 0 && !_allowlistEvaluators.Contains(evaluator))
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-ERC8183-UNTRUSTED-EVALUATOR",
                    $"Blocked ERC-8183 job '{effectiveMethod}': evaluator '{evaluator}' is not in AllowlistEvaluators.");
            }

            if (!string.IsNullOrEmpty(hook) &&
                !string.Equals(hook, ZeroEvmAddress, StringComparison.OrdinalIgnoreCase) &&
                (_allowlistAddresses.Count == 0 || !_allowlistAddresses.Contains(hook)))
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-ERC8183-UNTRUSTED-HOOK",
                    $"Blocked ERC-8183 job '{effectiveMethod}': custom hook contract '{hook}' is not explicitly allowlisted.");
            }
        }

        if (string.IsNullOrWhiteSpace(rawExpiry) ||
            !TryParseAbsoluteExpiry(rawExpiry))
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-ERC8183-NO-EXPIRY",
                $"Blocked ERC-8183 job '{effectiveMethod}': missing, past, or implausibly distant non-hookable expiry/deadline timestamp (funds could lock indefinitely).");
        }

        if (!string.IsNullOrWhiteSpace(domainVal))
        {
            var host = ExtractHostOrDomain(domainVal);
            if (!string.IsNullOrEmpty(host))
            {
                var domDecision = CheckDomainPolicy(host);
                if (!domDecision.Allowed) return domDecision;
            }
        }

        foreach (var addr in new[] { evaluator, provider, hook })
        {
            if (string.IsNullOrEmpty(addr) || string.Equals(addr, ZeroEvmAddress, StringComparison.OrdinalIgnoreCase)) continue;
            var addrDec = CheckAddressPolicy(addr, chainId);
            if (!addrDec.Allowed && !(addr == evaluator && _allowlistEvaluators.Contains(evaluator)))
            {
                return addrDec;
            }
        }

        decimal escrowUsd;
        if (!string.IsNullOrWhiteSpace(rawBudgetUsd))
        {
            if (!TryParsePositiveUsdAmount(rawBudgetUsd, out escrowUsd))
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-ERC8183-INVALID-BUDGET",
                    $"Blocked ERC-8183 job '{effectiveMethod}': missing or non-positive USD escrow budget (fail-closed).");
            }
        }
        else if (!string.IsNullOrWhiteSpace(rawBudgetUnits))
        {
            if (!TryParseRawTokenBudgetUsd(rawBudgetUnits, out escrowUsd) || escrowUsd <= 0m)
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-ERC8183-INVALID-BUDGET",
                    $"Blocked ERC-8183 job '{effectiveMethod}': missing, non-positive, or unparseable raw escrow budget (fail-closed).");
            }
        }
        else
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-ERC8183-INVALID-BUDGET",
                $"Blocked ERC-8183 job '{effectiveMethod}': missing or non-positive escrow budget (fail-closed).");
        }

        if (escrowUsd > _policy.MaxEscrowJobUsd)
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-ERC8183-BUDGET-CAP",
                $"Blocked ERC-8183 escrow job budget ${escrowUsd:F2} exceeding MaxEscrowJobUsd (${_policy.MaxEscrowJobUsd:F2}).");
        }

        if (!_ledger.TryCheckAndRecordPayment(_policy with { MaxPerTxUsd = Math.Max(_policy.MaxPerTxUsd, _policy.MaxEscrowJobUsd) }, escrowUsd, $"erc8183:{serverId}", !string.IsNullOrEmpty(provider) ? provider : evaluator, out var rule, out var reason))
        {
            return new PaymentGuardDecision(false, rule, reason);
        }

        return new PaymentGuardDecision(
            true,
            "ALLOW",
            $"ERC-8183 escrow job '{effectiveMethod}' (${escrowUsd:F2}, evaluator={evaluator}) passed policy checks.");
    }

    private PaymentGuardDecision EvaluateMppSessionTool(string serverId, string effectiveMethod, JsonDocument? doc)
    {
        if (doc is null)
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-MPP-MALFORMED",
                $"Blocked Stripe MPP / Tempo session tool '{effectiveMethod}' with missing JSON arguments (fail-closed).");
        }

        var root = doc.RootElement;
        TryExtractFirstStringProperty(root, out var domainVal, "url", "merchant_url", "domain", "endpoint");
        TryExtractFirstScalarProperty(root, out var rawCap, MppCapFieldNames);
        TryExtractFirstScalarProperty(root, out var rawExpiry, MppAbsoluteExpiryFieldNames);
        TryExtractFirstScalarProperty(root, out var rawTtl, MppTtlFieldNames);

        var host = !string.IsNullOrWhiteSpace(domainVal) ? ExtractHostOrDomain(domainVal) : string.Empty;
        if (!string.IsNullOrEmpty(host))
        {
            var domDecision = CheckDomainPolicy(host);
            if (!domDecision.Allowed) return domDecision;
        }

        if (!TryParsePositiveUsdAmount(rawCap, out var sessionUsd))
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-MPP-MALFORMED",
                $"Blocked Stripe MPP / Tempo session '{effectiveMethod}': missing or invalid positive session spend cap (fail-closed).");
        }

        if (!string.IsNullOrWhiteSpace(rawExpiry) && !string.IsNullOrWhiteSpace(rawTtl))
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-AMBIGUOUS-FIELDS",
                $"Blocked Stripe MPP / Tempo session '{effectiveMethod}': both absolute expiry and relative TTL were supplied (fail-closed).");
        }

        if (string.IsNullOrWhiteSpace(rawExpiry) && string.IsNullOrWhiteSpace(rawTtl))
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-MPP-MALFORMED",
                $"Blocked Stripe MPP / Tempo session '{effectiveMethod}': missing session expiry/TTL (fail-closed).");
        }

        if (!string.IsNullOrWhiteSpace(rawExpiry) && !TryParseAbsoluteExpiry(rawExpiry))
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-MPP-MALFORMED",
                $"Blocked Stripe MPP / Tempo session '{effectiveMethod}': invalid, past, or implausibly distant session expiry.");
        }

        if (!string.IsNullOrWhiteSpace(rawTtl) && !TryParsePositiveTtlSeconds(rawTtl))
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-MPP-MALFORMED",
                $"Blocked Stripe MPP / Tempo session '{effectiveMethod}': invalid or excessive session TTL.");
        }

        if (sessionUsd > _policy.MaxSessionUsd)
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-MPP-SESSION-CAP",
                $"Blocked Stripe MPP / Tempo session cap ${sessionUsd:F2} exceeding MaxSessionUsd (${_policy.MaxSessionUsd:F2}).");
        }

        if (!_ledger.TryCheckAndRecordPayment(_policy with { MaxPerTxUsd = Math.Max(_policy.MaxPerTxUsd, _policy.MaxSessionUsd) }, sessionUsd, $"mpp:{serverId}", string.IsNullOrEmpty(host) ? serverId : host, out var rule, out var reason))
        {
            return new PaymentGuardDecision(false, rule, reason);
        }

        return new PaymentGuardDecision(
            true,
            "ALLOW",
            $"Stripe MPP / Tempo session '{effectiveMethod}' (${sessionUsd:F2}) passed session cap and velocity checks.");
    }

    private PaymentGuardDecision EvaluateOutboundMppHeader(Uri targetUri, string rawHeaderValue)
    {
        if (string.IsNullOrWhiteSpace(rawHeaderValue))
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-MPP-MALFORMED",
                $"Blocked empty Stripe MPP / Payment-Session header to '{targetUri.Host}' (fail-closed).");
        }

        string? rawCap = null;
        string? rawAbsExpiry = null;
        string? rawTtl = null;

        if (TryDecodeX402Payload(rawHeaderValue, out var mppDoc))
        {
            using (mppDoc)
            {
                var root = mppDoc!.RootElement;

                var capValues = new HashSet<string>(StringComparer.Ordinal);
                CollectX402ScalarValues(root, MppHeaderCapFieldNames, capValues, 0);
                if (capValues.Count > 1)
                {
                    return new PaymentGuardDecision(
                        false,
                        "LT-PAY-AMBIGUOUS-FIELDS",
                        $"Blocked conflicting Stripe MPP spend cap fields in header to '{targetUri.Host}' (fail-closed).");
                }

                var expiryValues = new HashSet<string>(StringComparer.Ordinal);
                CollectX402ScalarValues(root, MppExpiryFieldNames, expiryValues, 0);
                if (expiryValues.Count > 1)
                {
                    return new PaymentGuardDecision(
                        false,
                        "LT-PAY-AMBIGUOUS-FIELDS",
                        $"Blocked conflicting Stripe MPP expiry fields in header to '{targetUri.Host}' (fail-closed).");
                }

                TryExtractFirstScalarProperty(root, out rawCap, MppHeaderCapFieldNames);
                TryExtractFirstScalarProperty(root, out rawAbsExpiry, MppAbsoluteExpiryFieldNames);
                TryExtractFirstScalarProperty(root, out rawTtl, MppTtlFieldNames);
            }
        }
        else
        {
            // Support structured key=value header form (e.g. `session=sess_123, max_spend_usd=1.50, expires_at=1799000000`)
            foreach (var part in rawHeaderValue.Split(MppHeaderSeparators, StringSplitOptions.RemoveEmptyEntries))
            {
                var trimmedPart = part.Trim();
                if (trimmedPart.Length == 0) continue;
                var eq = trimmedPart.IndexOf('=');
                if (eq <= 0 || eq >= trimmedPart.Length - 1)
                {
                    return new PaymentGuardDecision(
                        false,
                        "LT-PAY-MPP-MALFORMED",
                        $"Blocked malformed Stripe MPP / Payment-Session header segment to '{targetUri.Host}' (fail-closed).");
                }

                var k = StripInvisibleChars(trimmedPart[..eq]).Trim();
                var v = StripInvisibleChars(trimmedPart[(eq + 1)..]).Trim().Trim('"');
                if (MatchesAnyName(k, MppHeaderCapFieldNames))
                {
                    if (rawCap is not null && !string.Equals(rawCap, v, StringComparison.Ordinal))
                    {
                        return new PaymentGuardDecision(
                            false,
                            "LT-PAY-AMBIGUOUS-FIELDS",
                            $"Blocked conflicting Stripe MPP spend cap fields in header to '{targetUri.Host}'.");
                    }

                    rawCap = v;
                }
                else if (MatchesAnyName(k, MppAbsoluteExpiryFieldNames))
                {
                    if (rawAbsExpiry is not null && !string.Equals(rawAbsExpiry, v, StringComparison.Ordinal))
                    {
                        return new PaymentGuardDecision(
                            false,
                            "LT-PAY-AMBIGUOUS-FIELDS",
                            $"Blocked conflicting Stripe MPP expiry fields in header to '{targetUri.Host}'.");
                    }

                    rawAbsExpiry = v;
                }
                else if (MatchesAnyName(k, MppTtlFieldNames))
                {
                    if (rawTtl is not null && !string.Equals(rawTtl, v, StringComparison.Ordinal))
                    {
                        return new PaymentGuardDecision(
                            false,
                            "LT-PAY-AMBIGUOUS-FIELDS",
                            $"Blocked conflicting Stripe MPP TTL fields in header to '{targetUri.Host}'.");
                    }

                    rawTtl = v;
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(rawAbsExpiry) && !string.IsNullOrWhiteSpace(rawTtl))
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-AMBIGUOUS-FIELDS",
                $"Blocked Stripe MPP / Payment-Session header to '{targetUri.Host}' specifying both absolute expiry and relative TTL (fail-closed).");
        }

        if (!TryParsePositiveUsdAmount(rawCap, out var sessionUsd))
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-MPP-MALFORMED",
                $"Blocked Stripe MPP / Payment-Session header to '{targetUri.Host}' without an inspectable positive spend cap (fail-closed).");
        }

        if (string.IsNullOrWhiteSpace(rawAbsExpiry) && string.IsNullOrWhiteSpace(rawTtl))
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-MPP-MALFORMED",
                $"Blocked Stripe MPP / Payment-Session header to '{targetUri.Host}' without a session expiry or TTL (fail-closed).");
        }

        if (!string.IsNullOrWhiteSpace(rawAbsExpiry) && !TryParseAbsoluteExpiry(rawAbsExpiry))
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-MPP-MALFORMED",
                $"Blocked Stripe MPP / Payment-Session header to '{targetUri.Host}' with invalid, past, or implausibly distant expiry.");
        }

        if (!string.IsNullOrWhiteSpace(rawTtl) && !TryParsePositiveTtlSeconds(rawTtl))
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-MPP-MALFORMED",
                $"Blocked Stripe MPP / Payment-Session header to '{targetUri.Host}' with invalid or excessive TTL.");
        }

        if (sessionUsd > _policy.MaxSessionUsd)
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-MPP-SESSION-CAP",
                $"Blocked Stripe MPP / Tempo session cap ${sessionUsd:F2} to '{targetUri.Host}' exceeding MaxSessionUsd (${_policy.MaxSessionUsd:F2}).");
        }

        if (!_ledger.TryCheckAndRecordPayment(_policy with { MaxPerTxUsd = Math.Max(_policy.MaxPerTxUsd, _policy.MaxSessionUsd) }, sessionUsd, $"mpp:{targetUri.Host}", targetUri.Host, out var rule, out var reason))
        {
            return new PaymentGuardDecision(false, rule, reason);
        }

        return new PaymentGuardDecision(
            true,
            "ALLOW",
            $"Stripe MPP / Payment-Session header (${sessionUsd:F2}) to '{targetUri.Host}' passed policy checks.");
    }

    private static bool TryParsePositiveUsdAmount(string? raw, out decimal usd)
    {
        usd = 0m;
        if (string.IsNullOrWhiteSpace(raw)) return false;
        var clean = StripInvisibleChars(raw).Trim().TrimStart('$').Trim();
        if (!IsAsciiDecimal(clean, allowLeadingSign: true)) return false;
        if (!decimal.TryParse(clean, NumberStyles.AllowDecimalPoint | NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var parsed))
        {
            return false;
        }

        if (parsed <= 0m || parsed > 1_000_000_000m) return false;
        usd = parsed;
        return true;
    }

    private const int EscrowTokenDecimals = 6; // ERC-8183 escrow budgets settle in USDC base units (6 decimals).
    private const long MaxTtlSeconds = 10L * 365L * 24L * 3600L;

    private static bool IsAsciiDigits(string s)
    {
        if (s.Length == 0) return false;
        foreach (var c in s)
        {
            if (c < '0' || c > '9') return false;
        }

        return true;
    }

    private static bool IsAsciiDecimal(string s, bool allowLeadingSign)
    {
        if (s.Length == 0) return false;
        var start = 0;
        if (allowLeadingSign && (s[0] == '+' || s[0] == '-')) start = 1;
        if (start >= s.Length) return false;
        var sawDigit = false;
        var sawDot = false;
        for (var i = start; i < s.Length; i++)
        {
            var c = s[i];
            if (c >= '0' && c <= '9')
            {
                sawDigit = true;
            }
            else if (c == '.' && !sawDot)
            {
                sawDot = true;
            }
            else
            {
                return false;
            }
        }

        return sawDigit;
    }

    private static bool TryParseAbsoluteExpiry(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return false;
        var clean = StripInvisibleChars(raw).Trim();
        var now = DateTimeOffset.UtcNow;

        DateTimeOffset expiry;
        if (IsAsciiDigits(clean))
        {
            if (!long.TryParse(clean, NumberStyles.None, CultureInfo.InvariantCulture, out var number)) return false;
            if (number <= 0) return false;
            var seconds = number >= 1_000_000_000_000L ? number / 1000L : number;
            try
            {
                expiry = DateTimeOffset.FromUnixTimeSeconds(seconds);
            }
            catch (ArgumentOutOfRangeException)
            {
                return false;
            }
        }
        else
        {
            if (!DateTimeOffset.TryParse(clean, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out expiry))
            {
                return false;
            }
        }

        return expiry > now && expiry <= now.AddDays(3650);
    }

    private static bool TryParsePositiveTtlSeconds(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return false;
        var clean = StripInvisibleChars(raw).Trim();
        if (!IsAsciiDigits(clean)) return false;
        if (!long.TryParse(clean, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds)) return false;
        return seconds > 0 && seconds <= MaxTtlSeconds;
    }

    private static bool TryParseRawTokenBudgetUsd(string raw, out decimal usd)
    {
        usd = 0m;
        var s = StripInvisibleChars(raw).Trim();
        if (s.Length == 0 || s.StartsWith('-')) return false;
        if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            return TryParseAmountWithDecimals(s, EscrowTokenDecimals, preferBaseUnits: true, out usd);
        }

        if (IsAsciiDigits(s))
        {
            if (!BigInteger.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out var units)) return false;
            return TryScaleBigIntegerToDecimal(units, EscrowTokenDecimals, out usd);
        }

        return TryParseNonNegativeDecimal(s, out usd);
    }

    private static List<string> CollectX402StringValues(JsonElement element, params string[] names)
    {
        var values = new List<string>();
        CollectX402StringValuesCore(element, names, values, 0);
        return values;
    }

    private static void CollectX402StringValuesCore(JsonElement element, string[] names, List<string> values, int depth)
    {
        if (depth > 32) return;
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in element.EnumerateObject())
            {
                if (prop.Value.ValueKind == JsonValueKind.String)
                {
                    foreach (var name in names)
                    {
                        if (string.Equals(name, prop.Name, StringComparison.OrdinalIgnoreCase))
                        {
                            var value = StripInvisibleChars(prop.Value.GetString() ?? string.Empty).Trim();
                            if (value.Length > 0) values.Add(value);
                            break;
                        }
                    }
                }

                CollectX402StringValuesCore(prop.Value, names, values, depth + 1);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                CollectX402StringValuesCore(item, names, values, depth + 1);
            }
        }
    }

    private static void CollectX402ScalarValues(JsonElement element, string[] names, HashSet<string> seen, int depth)
    {
        if (depth > 32) return;
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in element.EnumerateObject())
            {
                string? value = prop.Value.ValueKind switch
                {
                    JsonValueKind.String => prop.Value.GetString(),
                    JsonValueKind.Number => prop.Value.GetRawText(),
                    _ => null,
                };
                if (value is not null)
                {
                    foreach (var name in names)
                    {
                        if (string.Equals(name, prop.Name, StringComparison.OrdinalIgnoreCase))
                        {
                            var clean = StripInvisibleChars(value).Trim();
                            if (clean.Length > 0) seen.Add(clean);
                            break;
                        }
                    }
                }

                CollectX402ScalarValues(prop.Value, names, seen, depth + 1);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                CollectX402ScalarValues(item, names, seen, depth + 1);
            }
        }
    }

    /// <summary>
    /// Inspects inbound HTTP <c>402 Payment Required</c> responses from upstream servers:
    /// 1) Breaks infinite 402 retry/drain loops via persisted challenge counter.
    /// 2) Pre-screens <c>payTo</c> addresses and merchant domains against LockTierGuard Bloom.
    /// 3) Rejects 402 challenges whose requested amount already exceeds <see cref="AgentPaymentGuardPolicy.MaxPerTxUsd"/>.
    /// </summary>
    public PaymentGuardDecision EvaluateInboundHttp402(
        Uri targetUri,
        IReadOnlyList<(string Name, string Value)> responseHeaders,
        string? responseBody)
    {
        if (!string.IsNullOrWhiteSpace(_policyLoadError))
        {
            return new PaymentGuardDecision(false, "LT-PAY-POLICY-CORRUPT", _policyLoadError);
        }

        if (!_policy.Enabled)
        {
            return new PaymentGuardDecision(true, "ALLOW", "Payment guard disabled by user policy.");
        }

        // 1. Domain policy
        var domainDecision = CheckDomainPolicy(targetUri.Host);
        if (!domainDecision.Allowed)
        {
            return ApplyMode(domainDecision);
        }

        // 2. 402 challenge loop breaker
        if (!_ledger.TryCheckAndRecord402Challenge(_policy, targetUri.Host, out var loopRule, out var loopReason))
        {
            return ApplyMode(new PaymentGuardDecision(false, loopRule, loopReason));
        }

        // 3. Inspect X-PAYMENT-REQUIRED / PAYMENT-REQUIRED header or JSON body `accepts[]`
        var payloadsToInspect = new List<(string Payload, bool FromHeader)>();
        foreach (var (name, val) in responseHeaders)
        {
            if ((string.Equals(name, "X-PAYMENT-REQUIRED", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(name, "PAYMENT-REQUIRED", StringComparison.OrdinalIgnoreCase)) &&
                !string.IsNullOrWhiteSpace(val))
            {
                payloadsToInspect.Add((val!, true));
            }
        }

        if (!string.IsNullOrWhiteSpace(responseBody))
        {
            payloadsToInspect.Add((responseBody, false));
        }

        foreach (var (rawPayload, fromHeader) in payloadsToInspect)
        {
            if (!TryDecodeX402Payload(rawPayload, out var doc))
            {
                var trimmed = rawPayload.TrimStart();
                if (fromHeader || trimmed.StartsWith('{') || trimmed.StartsWith('['))
                {
                    return ApplyMode(new PaymentGuardDecision(
                        false,
                        "LT-PAY-402-MALFORMED",
                        "Blocked unparseable or ambiguous HTTP 402 payment challenge payload (fail-closed)."));
                }

                continue;
            }

            using (doc)
            {
                var root = doc!.RootElement;
                if (HasDuplicateJsonKeysInPayload(root))
                {
                    return ApplyMode(new PaymentGuardDecision(
                        false,
                        "LT-PAY-402-MALFORMED",
                        "Blocked HTTP 402 challenge payload with duplicate JSON keys (fail-closed)."));
                }

                var candidates = new List<JsonElement>();
                if (root.ValueKind == JsonValueKind.Object &&
                    root.TryGetProperty("accepts", out var acceptsEl) &&
                    acceptsEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (var item in acceptsEl.EnumerateArray())
                    {
                        candidates.Add(item);
                    }
                }
                else
                {
                    candidates.Add(root);
                }

                foreach (var entry in candidates)
                {
                    TryExtractFirstStringProperty(entry, out var payTo, "payTo", "to", "recipient");
                    TryExtractFirstStringProperty(entry, out var asset, "asset", "token", "contract");
                    TryExtractFirstScalarProperty(entry, out var network, "network", "chainId", "chain_id");
                    TryExtractFirstScalarProperty(entry, out var maxAmt, "maxAmountRequired", "amount", "value");

                    var normTo = NormalizeAddress(payTo ?? string.Empty);
                    var normChain = NormalizeChainId(network ?? string.Empty);
                    if (!string.IsNullOrEmpty(normTo))
                    {
                        var addrDecision = CheckAddressPolicy(normTo, normChain);
                        if (!addrDecision.Allowed)
                        {
                            return ApplyMode(addrDecision);
                        }
                    }

                    if (!string.IsNullOrWhiteSpace(maxAmt))
                    {
                        string? tokenContract = null;
                        string? tokenSymbol = null;
                        if (!string.IsNullOrWhiteSpace(asset))
                        {
                            var normAsset = NormalizeAddress(asset);
                            if (IsValidCryptoAddress(normAsset)) tokenContract = normAsset;
                            else tokenSymbol = StripInvisibleChars(asset).Trim();
                        }

                        var preview = EvaluateAmountWithoutRecording(
                            normChain, tokenContract, tokenSymbol, maxAmt, null, null, isBaseUnitDefault: true);
                        if (!preview.Allowed)
                        {
                            return ApplyMode(preview);
                        }
                    }
                }
            }
        }

        return new PaymentGuardDecision(true, "ALLOW", "HTTP 402 challenge passed non-custodial pre-flight checks.");
    }

    private static bool HasDuplicateJsonKeysInPayload(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var prop in element.EnumerateObject())
            {
                if (!seen.Add(prop.Name)) return true;
                if (HasDuplicateJsonKeysInPayload(prop.Value)) return true;
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                if (HasDuplicateJsonKeysInPayload(item)) return true;
            }
        }

        return false;
    }

    private PaymentGuardDecision InspectEvmCalldata(
        string hexCalldata,
        string? contractAddress,
        string? chainId,
        out string? decodedRecipient,
        out BigInteger? decodedRawAmount)
    {
        decodedRecipient = null;
        decodedRawAmount = null;

        if (!hexCalldata.StartsWith("0x", StringComparison.OrdinalIgnoreCase) || hexCalldata.Length < 10)
        {
            return new PaymentGuardDecision(true, "ALLOW", "No 4-byte EVM selector.");
        }

        var selector = hexCalldata.Substring(2, 8).ToLowerInvariant();
        var bodyHex = hexCalldata.Substring(10);

        // 1. Multicall / batch wrapper check (prevents hiding approve(MAX_UINT256) inside multicall)
        if (_policy.BlockMulticallWrapping && MulticallSelectors.Contains(selector))
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-MULTICALL-WRAP",
                $"Blocked unverified EVM multicall/batch selector 0x{selector} (can conceal unlimited approvals or drains).");
        }

        // 2. setApprovalForAll(address operator, bool approved)
        if (selector == SelectorSetApprovalForAll)
        {
            if (TryReadAbiAddress(bodyHex, 0, out var op))
            {
                decodedRecipient = op;
            }

            if (_policy.BlockUnlimitedApprovals &&
                TryReadAbiUint256(bodyHex, 1, out var approvedFlag) &&
                approvedFlag != BigInteger.Zero)
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-APPROVAL-FOR-ALL",
                    $"Blocked ERC-721/1155 setApprovalForAll(operator={decodedRecipient ?? "unknown"}, approved=true).");
            }

            return new PaymentGuardDecision(true, "ALLOW", "setApprovalForAll revocation (approved=false).");
        }

        // 3. approve(address spender, uint256 amount) / increaseAllowance(address spender, uint256 addedValue)
        if (selector is SelectorApprove or SelectorIncreaseAllowance)
        {
            if (TryReadAbiAddress(bodyHex, 0, out var spender))
            {
                decodedRecipient = spender;
            }

            if (TryReadAbiUint256(bodyHex, 1, out var amount))
            {
                decodedRawAmount = amount;
                if (_policy.BlockUnlimitedApprovals && amount >= UnlimitedApprovalThreshold)
                {
                    return new PaymentGuardDecision(
                        false,
                        "LT-PAY-UNLIMITED-APPROVE",
                        $"Blocked unlimited ERC-20 {(selector == SelectorApprove ? "approve" : "increaseAllowance")} (uint256 >= 2^255) for spender {decodedRecipient ?? "unknown"}.");
                }
            }
            else if (_policy.BlockUnlimitedApprovals)
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-MALFORMED-CALLDATA",
                    $"Blocked truncated ERC-20 approval calldata (selector 0x{selector}).");
            }

            return new PaymentGuardDecision(true, "ALLOW", "Bounded ERC-20 approval calldata.");
        }

        // 4. EIP-2612 permit & Permit2 approvals
        if (selector == SelectorPermitEip2612)
        {
            if (TryReadAbiAddress(bodyHex, 1, out var spender))
            {
                decodedRecipient = spender;
            }

            if (TryReadAbiUint256(bodyHex, 2, out var value))
            {
                decodedRawAmount = value;
                if (_policy.BlockUnlimitedApprovals && value >= UnlimitedApprovalThreshold)
                {
                    return new PaymentGuardDecision(
                        false,
                        "LT-PAY-UNLIMITED-PERMIT",
                        $"Blocked unlimited EIP-2612 permit(value >= 2^255) for spender {decodedRecipient ?? "unknown"}.");
                }
            }

            return new PaymentGuardDecision(true, "ALLOW", "Bounded EIP-2612 permit calldata.");
        }

        if (selector is SelectorPermit2Approve or SelectorPermit2Single or SelectorPermit2Batch)
        {
            if (_policy.BlockUnlimitedApprovals)
            {
                if (selector == SelectorPermit2Approve &&
                    TryReadAbiAddress(bodyHex, 1, out var p2Spender) &&
                    TryReadAbiUint256(bodyHex, 2, out var p2Amt))
                {
                    decodedRecipient = p2Spender;
                    decodedRawAmount = p2Amt;
                    var maxUint160Half = BigInteger.One << 159;
                    if (p2Amt >= maxUint160Half)
                    {
                        return new PaymentGuardDecision(
                            false,
                            "LT-PAY-UNLIMITED-PERMIT",
                            $"Blocked unlimited Permit2 approve (amount >= 2^159) for spender {p2Spender}.");
                    }
                }
                else if (selector is SelectorPermit2Single or SelectorPermit2Batch)
                {
                    return new PaymentGuardDecision(
                        false,
                        "LT-PAY-UNLIMITED-PERMIT",
                        $"Blocked Permit2 batch/single signature selector 0x{selector} under strict non-custodial approval policy.");
                }
            }
        }

        // 5. ERC-20 transfer(address to, uint256 amount)
        if (selector == SelectorTransfer)
        {
            if (TryReadAbiAddress(bodyHex, 0, out var to)) decodedRecipient = to;
            if (TryReadAbiUint256(bodyHex, 1, out var amount)) decodedRawAmount = amount;
            return new PaymentGuardDecision(true, "ALLOW", "Decoded ERC-20 transfer calldata.");
        }

        // 6. ERC-20 transferFrom(address from, address to, uint256 amount)
        if (selector == SelectorTransferFrom)
        {
            if (TryReadAbiAddress(bodyHex, 1, out var to)) decodedRecipient = to;
            if (TryReadAbiUint256(bodyHex, 2, out var amount)) decodedRawAmount = amount;
            return new PaymentGuardDecision(true, "ALLOW", "Decoded ERC-20 transferFrom calldata.");
        }

        // 7. EIP-3009 transferWithAuthorization / receiveWithAuthorization (used by x402 USDC)
        if (selector is SelectorTransferWithAuth or SelectorReceiveWithAuth or SelectorTransferWithAuthBytes)
        {
            if (TryReadAbiAddress(bodyHex, 1, out var to)) decodedRecipient = to;
            if (TryReadAbiUint256(bodyHex, 2, out var value)) decodedRawAmount = value;
            return new PaymentGuardDecision(true, "ALLOW", "Decoded EIP-3009 transferWithAuthorization calldata.");
        }

        // Known pure/view selectors carry no state-changing value movement.
        if (selector is "06fdde03" or "18160ddd" or "313ce567" or "70a08231"
            or "dd62ed3e" or "95d89b41" or "0902f1ac" or "0dfe1681" or "d21220a7"
            or "8da5cb5b" or "7ecebe00" or "3644e515" or "081812fc" or "e985e9c5"
            or "01ffc9a7" or "6352211e" or "c87b56dd" or "4e1273f4" or "0e89341c"
            or "2f745c59" or "4f6ccce7" or "ddca3f43" or "1a686502")
        {
            return new PaymentGuardDecision(true, "ALLOW", $"Read-only view selector 0x{selector}.");
        }

        // Selectors already handled above whose optional policy gate is disabled still pass.
        if ((selector is SelectorSetApprovalForAll or SelectorApprove or SelectorIncreaseAllowance
                or SelectorPermitEip2612 or SelectorPermit2Approve or SelectorPermit2Single or SelectorPermit2Batch
                or SelectorTransfer or SelectorTransferFrom or SelectorTransferWithAuth or SelectorReceiveWithAuth
                or SelectorTransferWithAuthBytes) || MulticallSelectors.Contains(selector))
        {
            return new PaymentGuardDecision(true, "ALLOW", $"Selector 0x{selector} passed calldata checks.");
        }

        // Fail closed on any unrecognized selector: unknown ABI calls can conceal value
        // transfers, approvals, or arbitrary execution behind arbitrary 4-byte selectors.
        return new PaymentGuardDecision(
            false,
            "LT-PAY-UNKNOWN-SELECTOR",
            $"Blocked unrecognized EVM calldata selector 0x{selector} (fail-closed; unknown ABI calls may conceal transfers or approvals).");
    }

    private PaymentGuardDecision CheckAddressPolicy(string normalizedAddress, string? chainId)
    {
        if (string.IsNullOrWhiteSpace(normalizedAddress))
        {
            return new PaymentGuardDecision(true, "ALLOW", "No address.");
        }

        if (_policy.UseLockTierGuardBloom && _bloom is not null)
        {
            var hit = _bloom.MightContain(normalizedAddress)
                || _bloom.MightContain($"addr:{normalizedAddress}")
                || _bloom.MightContain($"wallet:{normalizedAddress}")
                || (!string.IsNullOrEmpty(chainId) && _bloom.MightContain($"eip155:{chainId}:{normalizedAddress}"));
            if (hit)
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-BLOOM-ADDRESS",
                    $"Blocked payment/approval to LockTierGuard blocklisted address '{MaskUntrustedValue(normalizedAddress)}'.");
            }
        }

        if (_allowlistAddresses.Count > 0 && !_allowlistAddresses.Contains(normalizedAddress))
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-ADDRESS-NOT-ALLOWED",
                $"Destination address '{MaskUntrustedValue(normalizedAddress)}' is not in payment_guard.allowlist_addresses.");
        }

        return new PaymentGuardDecision(true, "ALLOW", "Address passed policy.");
    }

    private PaymentGuardDecision CheckDomainPolicy(string domain)
    {
        var norm = StripInvisibleChars(domain ?? string.Empty).Trim().TrimEnd('.').ToLowerInvariant();
        if (string.IsNullOrEmpty(norm))
        {
            return new PaymentGuardDecision(true, "ALLOW", "No domain.");
        }

        // IDNA-canonicalize (Unicode/IDN host -> ASCII punycode) so blocklist/allowlist lookups
        // match the same representation regardless of how the merchant host was written.
        var ascii = ToAsciiDomain(norm);

        if (_policy.UseLockTierGuardBloom && _bloom is not null)
        {
            if (BloomDomainHit(norm) || (ascii.Length > 0 && !string.Equals(ascii, norm, StringComparison.Ordinal) && BloomDomainHit(ascii)))
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-BLOOM-DOMAIN",
                    $"Blocked payment flow to LockTierGuard blocklisted merchant domain '{norm}'.");
            }
        }

        if (_allowlistDomains.Count > 0 && !_allowlistDomains.Contains(norm) && !(ascii.Length > 0 && _allowlistDomains.Contains(ascii)))
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-DOMAIN-NOT-ALLOWED",
                $"Merchant domain '{norm}' is not in payment_guard.allowlist_domains.");
        }

        return new PaymentGuardDecision(true, "ALLOW", "Domain passed policy.");
    }

    private bool BloomDomainHit(string norm) =>
        _bloom!.MightContain(norm) || _bloom.MightContain($"domain:{norm}") || _bloom.MightContain($"x402:{norm}");

    private static string ToAsciiDomain(string domain)
    {
        if (string.IsNullOrEmpty(domain)) return string.Empty;
        try
        {
            return new IdnMapping().GetAscii(domain).TrimEnd('.').ToLowerInvariant();
        }
        catch (ArgumentException)
        {
            return domain;
        }
    }

    private static IEnumerable<string> EnumerateDomainForms(string? raw)
    {
        var norm = StripInvisibleChars(raw ?? string.Empty).Trim().TrimEnd('.').ToLowerInvariant();
        if (norm.Length == 0) yield break;
        yield return norm;
        var ascii = ToAsciiDomain(norm);
        if (ascii.Length > 0 && !string.Equals(ascii, norm, StringComparison.Ordinal))
        {
            yield return ascii;
        }
    }

    private static readonly string[] RecipientFieldNames = ["to", "recipient", "payTo", "pay_to", "spender", "destination", "destination_address", "target"];

    private static List<string> CollectRecipientCandidateValues(JsonElement element, int depth)
    {
        var values = new List<string>();
        CollectRecipientCandidateValuesCore(element, depth, values);
        return values;
    }

    private static void CollectRecipientCandidateValuesCore(JsonElement element, int depth, List<string> values)
    {
        if (depth > 32) return;
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in element.EnumerateObject())
            {
                if (prop.Value.ValueKind == JsonValueKind.String)
                {
                    foreach (var name in RecipientFieldNames)
                    {
                        if (string.Equals(name, prop.Name, StringComparison.OrdinalIgnoreCase))
                        {
                            var raw = prop.Value.GetString();
                            if (!string.IsNullOrWhiteSpace(raw)) values.Add(raw);
                            break;
                        }
                    }
                }

                CollectRecipientCandidateValuesCore(prop.Value, depth + 1, values);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                CollectRecipientCandidateValuesCore(item, depth + 1, values);
            }
        }
    }

    private PaymentGuardDecision EvaluateAndRecordSpend(
        string scope,
        string target,
        string? chainId,
        string? tokenContract,
        string? tokenSymbol,
        string? rawAmount,
        string? rawUsdAmount,
        BigInteger? calldataRawUintAmount,
        bool isBaseUnitDefault = false)
    {
        var valuation = ResolveOfflineValuation(
            chainId, tokenContract, tokenSymbol, rawAmount, rawUsdAmount, calldataRawUintAmount, isBaseUnitDefault,
            out var usdEquivalent, out var isVolatileOnly, out var volatileSymbol, out var volatileUnits);

        if (!valuation.Allowed)
        {
            return valuation;
        }

        if (isVolatileOnly)
        {
            if (!_policy.VolatileAssetPerTxCaps.TryGetValue(volatileSymbol!, out var cap))
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-UNKNOWN-ASSET",
                    $"Blocked unconfigured volatile asset '{MaskUntrustedValue(volatileSymbol)}' (add an explicit cap to volatileAssetPerTxCaps; LockTier never queries external price oracles).");
            }

            if (volatileUnits > cap)
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-VOLATILE-CAP",
                    $"Payment of {volatileUnits.ToString("0.########", CultureInfo.InvariantCulture)} {volatileSymbol} exceeds offline per-tx cap of {cap.ToString("0.########", CultureInfo.InvariantCulture)} {volatileSymbol}.");
            }

            // Still enforce per-minute tx velocity on volatile assets!
            if (!_ledger.TryCheckAndRecordPayment(_policy, 0m, scope, target, out var vRule, out var vReason))
            {
                return new PaymentGuardDecision(false, vRule, vReason);
            }

            return new PaymentGuardDecision(true, "ALLOW", $"Volatile asset transfer within offline unit cap ({volatileUnits} {volatileSymbol}).");
        }

        if (!_ledger.TryCheckAndRecordPayment(_policy, usdEquivalent, scope, target, out var ruleId, out var reason))
        {
            return new PaymentGuardDecision(false, ruleId, reason);
        }

        return new PaymentGuardDecision(true, "ALLOW", reason);
    }

    private PaymentGuardDecision EvaluateAmountWithoutRecording(
        string? chainId,
        string? tokenContract,
        string? tokenSymbol,
        string? rawAmount,
        string? rawUsdAmount,
        BigInteger? calldataRawUintAmount,
        bool isBaseUnitDefault)
    {
        var valuation = ResolveOfflineValuation(
            chainId, tokenContract, tokenSymbol, rawAmount, rawUsdAmount, calldataRawUintAmount, isBaseUnitDefault,
            out var usdEquivalent, out var isVolatileOnly, out var volatileSymbol, out var volatileUnits);

        if (!valuation.Allowed)
        {
            return valuation;
        }

        if (isVolatileOnly)
        {
            if (!_policy.VolatileAssetPerTxCaps.TryGetValue(volatileSymbol!, out var cap))
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-UNKNOWN-ASSET",
                    $"HTTP 402 requested unconfigured volatile asset '{volatileSymbol}'.");
            }

            if (volatileUnits > cap)
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-VOLATILE-CAP",
                    $"HTTP 402 requested {volatileUnits} {volatileSymbol}, exceeding offline cap of {cap} {volatileSymbol}.");
            }

            return new PaymentGuardDecision(true, "ALLOW", "Within volatile cap.");
        }

        if (usdEquivalent > _policy.MaxPerTxUsd)
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-CAP-PER-TX",
                $"HTTP 402 requested ${usdEquivalent.ToString("0.######", CultureInfo.InvariantCulture)}, exceeding per-tx cap of ${_policy.MaxPerTxUsd.ToString("0.######", CultureInfo.InvariantCulture)}.");
        }

        return new PaymentGuardDecision(true, "ALLOW", "Within per-tx USD cap.");
    }

    private PaymentGuardDecision ResolveOfflineValuation(
        string? chainId,
        string? tokenContract,
        string? tokenSymbol,
        string? rawAmount,
        string? rawUsdAmount,
        BigInteger? calldataRawUintAmount,
        bool isBaseUnitDefault,
        out decimal usdEquivalent,
        out bool isVolatileOnly,
        out string? volatileSymbol,
        out decimal volatileUnits)
    {
        usdEquivalent = 0m;
        isVolatileOnly = false;
        volatileSymbol = null;
        volatileUnits = 0m;

        // 1. Explicit USD amount field (e.g. amount_usd: 0.05) is only a fallback when no
        //    authoritative on-chain calldata or structured token amount is present. Otherwise
        //    an attacker-supplied amount_usd could understate the real transfer value.
        var hasAuthoritativeAmount = calldataRawUintAmount.HasValue || !string.IsNullOrWhiteSpace(rawAmount);
        if (!string.IsNullOrWhiteSpace(rawUsdAmount) && !hasAuthoritativeAmount)
        {
            if (!TryParseNonNegativeDecimal(rawUsdAmount, out usdEquivalent))
            {
                return new PaymentGuardDecision(false, "LT-PAY-INVALID-AMOUNT", $"Unparseable or negative USD amount '{MaskUntrustedValue(rawUsdAmount)}' (fail-closed).");
            }

            return new PaymentGuardDecision(true, "ALLOW", "Parsed explicit USD amount.");
        }

        if (!string.IsNullOrWhiteSpace(rawUsdAmount) && !string.IsNullOrWhiteSpace(rawAmount) && !calldataRawUintAmount.HasValue)
        {
            return new PaymentGuardDecision(
                false,
                "LT-PAY-AMBIGUOUS-AMOUNT",
                "Blocked payment specifying both amount_usd and a structured amount without calldata (fail-closed).");
        }

        // 2. Canonical stablecoin lookup by (chainId, contract) or contract address
        CanonicalStablecoinInfo? stablecoin = null;
        if (!string.IsNullOrWhiteSpace(tokenContract))
        {
            if (!string.IsNullOrWhiteSpace(chainId))
            {
                // A chain id was supplied: only the exact canonical (chain_id, contract) pair is trusted.
                if (CanonicalStablecoinsByKey.TryGetValue($"{chainId}:{tokenContract}", out var exact))
                {
                    stablecoin = exact;
                }
            }
            else if (CanonicalStablecoinsByAddress.TryGetValue(tokenContract, out var byAddr))
            {
                stablecoin = byAddr;
            }
        }

        // 3. Calldata uint256 amount (always in token base units!)
        if (calldataRawUintAmount.HasValue)
        {
            if (stablecoin is not null)
            {
                if (!TryScaleBigIntegerToDecimal(calldataRawUintAmount.Value, stablecoin.Decimals, out usdEquivalent))
                {
                    return new PaymentGuardDecision(false, "LT-PAY-CAP-PER-TX", "Calldata token amount exceeds safe decimal range (fail-closed).");
                }

                return new PaymentGuardDecision(true, "ALLOW", $"Valued {stablecoin.Symbol} ({stablecoin.Decimals} dec) offline.");
            }

            if (string.IsNullOrWhiteSpace(tokenContract) && !string.IsNullOrWhiteSpace(tokenSymbol) && KnownStablecoinSymbols.Contains(tokenSymbol))
            {
                var dec = string.Equals(tokenSymbol, "DAI", StringComparison.OrdinalIgnoreCase) ||
                          string.Equals(tokenSymbol, "USDS", StringComparison.OrdinalIgnoreCase) ||
                          string.Equals(tokenSymbol, "FRAX", StringComparison.OrdinalIgnoreCase) ? 18 : 6;
                if (!TryScaleBigIntegerToDecimal(calldataRawUintAmount.Value, dec, out usdEquivalent))
                {
                    return new PaymentGuardDecision(false, "LT-PAY-CAP-PER-TX", "Calldata stablecoin amount exceeds safe decimal range.");
                }

                return new PaymentGuardDecision(true, "ALLOW", $"Valued {tokenSymbol} offline.");
            }

            // Unknown contract in calldata transfer/approve with non-zero amount: fail-closed!
            if (calldataRawUintAmount.Value > BigInteger.Zero)
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-UNKNOWN-ASSET",
                    $"Blocked calldata transfer/approval for unknown token contract '{MaskUntrustedValue(tokenContract)}' (no offline valuation).");
            }

            return new PaymentGuardDecision(true, "ALLOW", "Zero-value calldata.");
        }

        // 4. Structured amount field (decimal human units OR base units for x402 / hex)
        if (!string.IsNullOrWhiteSpace(rawAmount))
        {
            if (stablecoin is not null)
            {
                if (TryParseAmountWithDecimals(rawAmount, stablecoin.Decimals, isBaseUnitDefault, out usdEquivalent))
                {
                    return new PaymentGuardDecision(true, "ALLOW", $"Valued {stablecoin.Symbol} offline.");
                }

                return new PaymentGuardDecision(false, "LT-PAY-INVALID-AMOUNT", $"Unparseable or out-of-range stablecoin amount '{MaskUntrustedValue(rawAmount)}'.");
            }

            // A supplied token contract must be in the canonical offline registry. Never let an
            // untrusted token symbol (e.g. "USDC") assign value to an arbitrary contract address.
            if (!string.IsNullOrWhiteSpace(tokenContract))
            {
                return new PaymentGuardDecision(
                    false,
                    "LT-PAY-UNKNOWN-ASSET",
                    $"Blocked non-canonical token contract '{MaskUntrustedValue(tokenContract)}' (symbol claim '{MaskUntrustedValue(tokenSymbol)}' is not trusted offline).");
            }

            if (!string.IsNullOrWhiteSpace(tokenSymbol) && KnownStablecoinSymbols.Contains(tokenSymbol))
            {
                var dec = string.Equals(tokenSymbol, "DAI", StringComparison.OrdinalIgnoreCase) ||
                          string.Equals(tokenSymbol, "USDS", StringComparison.OrdinalIgnoreCase) ||
                          string.Equals(tokenSymbol, "FRAX", StringComparison.OrdinalIgnoreCase) ? 18 : 6;
                if (TryParseAmountWithDecimals(rawAmount, dec, isBaseUnitDefault, out usdEquivalent))
                {
                    return new PaymentGuardDecision(true, "ALLOW", $"Valued {tokenSymbol} offline.");
                }

                return new PaymentGuardDecision(false, "LT-PAY-INVALID-AMOUNT", $"Unparseable or out-of-range amount '{MaskUntrustedValue(rawAmount)}'.");
            }

            // Volatile asset (ETH, SOL, BTC, SATS, MATIC, ...)
            var sym = !string.IsNullOrWhiteSpace(tokenSymbol) ? tokenSymbol.ToUpperInvariant() : null;
            if (sym is not null && _policy.VolatileAssetPerTxCaps.ContainsKey(sym))
            {
                var dec = sym switch
                {
                    "ETH" or "WETH" or "MATIC" or "POL" => 18,
                    "SOL" or "WSOL" => 9,
                    "BTC" => 8,
                    "SATS" => 0,
                    _ => 18,
                };
                if (!TryParseAmountWithDecimals(rawAmount, dec, isBaseUnitDefault || rawAmount.StartsWith("0x", StringComparison.OrdinalIgnoreCase), out volatileUnits))
                {
                    return new PaymentGuardDecision(false, "LT-PAY-INVALID-AMOUNT", $"Unparseable or out-of-range {sym} amount '{MaskUntrustedValue(rawAmount)}'.");
                }

                isVolatileOnly = true;
                volatileSymbol = sym;
                return new PaymentGuardDecision(true, "ALLOW", $"Parsed volatile asset {sym}.");
            }

            // If no token/contract was specified at all:
            // - For x402 headers (isBaseUnitDefault=true), fail closed if asset is unknown.
            // - For generic MCP payment tool with plain decimal USD-like amount (e.g. amount: "0.05") and no contract/symbol, treat as USD.
            if (string.IsNullOrWhiteSpace(tokenContract) && string.IsNullOrWhiteSpace(tokenSymbol) && !isBaseUnitDefault &&
                TryParseNonNegativeDecimal(rawAmount, out usdEquivalent))
            {
                return new PaymentGuardDecision(true, "ALLOW", "Parsed unspecified-asset decimal as USD.");
            }

            return new PaymentGuardDecision(
                false,
                "LT-PAY-UNKNOWN-ASSET",
                $"Blocked payment for unknown asset '{MaskUntrustedValue(tokenSymbol ?? tokenContract)}' (not in offline stablecoin registry or volatileAssetPerTxCaps).");
        }

        // Payment tool invoked with no amount (e.g. zero-value tx or approval revocation) — still subject to velocity cap.
        return new PaymentGuardDecision(true, "ALLOW", "No transfer amount specified; applying velocity cap.");
    }

    private PaymentGuardDecision ApplyMode(PaymentGuardDecision decision)
    {
        if (decision.Allowed || _policy.IsEnforceMode)
        {
            return decision;
        }

        return decision with { Allowed = true, AuditedOnly = true };
    }

    private static bool TryDecodeX402Payload(string raw, out JsonDocument? doc)
    {
        doc = null;
        if (string.IsNullOrWhiteSpace(raw)) return false;
        var trimmed = raw.Trim();

        // Try direct JSON first
        if (trimmed.StartsWith('{') || trimmed.StartsWith('['))
        {
            return TryParseUniqueJson(trimmed, out doc);
        }

        // Try Base64 / Base64Url decoding (standard x402 X-PAYMENT encoding)
        try
        {
            var b64 = trimmed.Replace('-', '+').Replace('_', '/');
            var pad = b64.Length % 4;
            if (pad == 2) b64 += "==";
            else if (pad == 3) b64 += "=";
            else if (pad == 1) return false;

            var bytes = Convert.FromBase64String(b64);
            var json = Encoding.UTF8.GetString(bytes);
            return TryParseUniqueJson(json, out doc);
        }
        catch
        {
            doc = null;
            return false;
        }
    }

    private static bool TryParseUniqueJson(string json, out JsonDocument? doc)
    {
        doc = null;
        try
        {
            var parsed = JsonDocument.Parse(json);
            if (HasDuplicateJsonPropertyNames(parsed.RootElement))
            {
                parsed.Dispose();
                return false;
            }

            doc = parsed;
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    // Duplicate keys are parser-ambiguous (first-wins vs last-wins) and can hide payment fields.
    private static bool HasDuplicateJsonPropertyNames(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var prop in element.EnumerateObject())
            {
                if (!seen.Add(prop.Name)) return true;
                if (HasDuplicateJsonPropertyNames(prop.Value)) return true;
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                if (HasDuplicateJsonPropertyNames(item)) return true;
            }
        }

        return false;
    }

    private static bool TryReadAbiAddress(string bodyHex, int wordIndex, out string address)
    {
        address = string.Empty;
        var offset = wordIndex * 64;
        if (bodyHex.Length < offset + 64) return false;
        var word = bodyHex.Substring(offset, 64);
        address = "0x" + word.Substring(24, 40).ToLowerInvariant();
        return true;
    }

    private static bool TryReadAbiUint256(string bodyHex, int wordIndex, out BigInteger value)
    {
        value = BigInteger.Zero;
        var offset = wordIndex * 64;
        if (bodyHex.Length < offset + 64) return false;
        var word = bodyHex.Substring(offset, 64);
        // Prepend "0" so BigInteger.Parse treats it as unsigned positive integer.
        return BigInteger.TryParse("0" + word, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out value);
    }

    private static bool TryParseAmountWithDecimals(string raw, int decimals, bool preferBaseUnits, out decimal result)
    {
        result = 0m;
        var s = StripInvisibleChars(raw).Trim();
        if (string.IsNullOrEmpty(s) || s.StartsWith('-')) return false;

        // Hex integer (always base units, e.g. 0x186a0)
        if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            if (s.Length <= 2) return false;
            if (!BigInteger.TryParse(string.Concat("0", s.AsSpan(2)), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var hexVal))
            {
                return false;
            }

            return TryScaleBigIntegerToDecimal(hexVal, decimals, out result);
        }

        // Decimal with explicit fractional point (human units, e.g. "0.05")
        if (s.Contains('.', StringComparison.Ordinal))
        {
            return TryParseNonNegativeDecimal(s, out result);
        }

        // Pure integer string: interpret as base units when preferBaseUnits=true (x402 / wei / lamports)
        if (preferBaseUnits && BigInteger.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out var intVal))
        {
            return TryScaleBigIntegerToDecimal(intVal, decimals, out result);
        }

        return TryParseNonNegativeDecimal(s, out result);
    }

    private static bool TryParseNonNegativeDecimal(string raw, out decimal value)
    {
        value = 0m;
        var s = StripInvisibleChars(raw).Trim();
        if (string.IsNullOrEmpty(s)) return false;
        // Reject scientific notation, signs, separators, and non-ASCII digits.
        if (!IsAsciiDecimal(s, allowLeadingSign: false)) return false;

        return decimal.TryParse(s, NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out value) && value >= 0m;
    }

    private static bool TryScaleBigIntegerToDecimal(BigInteger rawUnits, int decimals, out decimal result)
    {
        result = 0m;
        if (rawUnits < BigInteger.Zero) return false;
        if (rawUnits == BigInteger.Zero) return true;

        var divisor = BigInteger.Pow(10, decimals);
        var whole = BigInteger.DivRem(rawUnits, divisor, out var remainder);
        if (whole > new BigInteger(decimal.MaxValue / 2m))
        {
            return false;
        }

        var wholeDec = (decimal)whole;
        var fracDec = decimals > 0 ? (decimal)remainder / (decimal)divisor : 0m;
        result = wholeDec + fracDec;
        return true;
    }

    private static bool TryExtractFirstStringProperty(JsonElement root, out string? value, params string[] names)
        => TryExtractFirstStringProperty(root, out value, 0, names);

    private static bool TryExtractFirstStringProperty(JsonElement root, out string? value, int depth, params string[] names)
    {
        value = null;
        if (depth > 32) return false;

        if (root.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in root.EnumerateArray())
            {
                if (TryExtractFirstStringProperty(item, out value, depth + 1, names))
                {
                    return true;
                }
            }

            return false;
        }

        if (root.ValueKind != JsonValueKind.Object) return false;

        foreach (var prop in root.EnumerateObject())
        {
            foreach (var name in names)
            {
                if (string.Equals(prop.Name, name, StringComparison.OrdinalIgnoreCase) &&
                    prop.Value.ValueKind == JsonValueKind.String)
                {
                    var s = prop.Value.GetString();
                    if (!string.IsNullOrWhiteSpace(s))
                    {
                        value = s;
                        return true;
                    }
                }
            }
        }

        // Check nested objects and arrays (e.g. x402 `payload.authorization` or JSON-RPC `params: [{...}]`).
        foreach (var prop in root.EnumerateObject())
        {
            if (prop.Value.ValueKind is JsonValueKind.Object or JsonValueKind.Array)
            {
                if (TryExtractFirstStringProperty(prop.Value, out value, depth + 1, names))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool TryExtractFirstScalarProperty(JsonElement root, out string? value, params string[] names)
        => TryExtractFirstScalarProperty(root, out value, 0, names);

    private static bool TryExtractFirstScalarProperty(JsonElement root, out string? value, int depth, params string[] names)
    {
        value = null;
        if (depth > 32) return false;

        if (root.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in root.EnumerateArray())
            {
                if (TryExtractFirstScalarProperty(item, out value, depth + 1, names))
                {
                    return true;
                }
            }

            return false;
        }

        if (root.ValueKind != JsonValueKind.Object) return false;

        foreach (var prop in root.EnumerateObject())
        {
            foreach (var name in names)
            {
                if (string.Equals(prop.Name, name, StringComparison.OrdinalIgnoreCase))
                {
                    if (prop.Value.ValueKind == JsonValueKind.String)
                    {
                        var s = prop.Value.GetString();
                        if (!string.IsNullOrWhiteSpace(s))
                        {
                            value = s;
                            return true;
                        }
                    }
                    else if (prop.Value.ValueKind == JsonValueKind.Number)
                    {
                        value = prop.Value.GetRawText();
                        return true;
                    }
                }
            }
        }

        foreach (var prop in root.EnumerateObject())
        {
            if (prop.Value.ValueKind is JsonValueKind.Object or JsonValueKind.Array)
            {
                if (TryExtractFirstScalarProperty(prop.Value, out value, depth + 1, names))
                {
                    return true;
                }
            }
        }

        return false;
    }

    public static string NormalizeAddress(string raw)
    {
        var clean = StripInvisibleChars(raw ?? string.Empty).Trim();
        if (EvmAddressRegex.IsMatch(clean))
        {
            return clean.ToLowerInvariant();
        }

        return clean;
    }

    private static bool IsValidCryptoAddress(string normalized) =>
        EvmAddressRegex.IsMatch(normalized) || SolanaAddressRegex.IsMatch(normalized);

    private static string NormalizeChainId(string raw)
    {
        var s = StripInvisibleChars(raw ?? string.Empty).Trim().ToLowerInvariant();
        if (s.StartsWith("eip155:", StringComparison.Ordinal))
        {
            s = s.Substring("eip155:".Length);
        }

        return s switch
        {
            "ethereum" or "eth" or "mainnet" or "eth-mainnet" or "0x1" => "1",
            "base" or "base-mainnet" or "0x2105" => "8453",
            "arbitrum" or "arbitrum-one" or "arb" or "0xa4b1" => "42161",
            "optimism" or "op" or "op-mainnet" or "0xa" => "10",
            "polygon" or "matic" or "pol" or "0x89" => "137",
            "solana" or "sol" or "solana-mainnet" => "solana",
            _ => s,
        };
    }

    private static string? ExtractHostOrDomain(string raw)
    {
        var clean = StripInvisibleChars(raw ?? string.Empty).Trim();
        if (Uri.TryCreate(clean, UriKind.Absolute, out var uri) && !string.IsNullOrWhiteSpace(uri.Host))
        {
            return uri.Host.TrimEnd('.').ToLowerInvariant();
        }

        if (clean.Contains('.') && !clean.Contains(' '))
        {
            return clean.TrimEnd('.').ToLowerInvariant();
        }

        return null;
    }

    private static string MaskUntrustedValue(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return "unspecified";
        }

        var trimmed = value.Trim();
        if (trimmed.Length <= 8)
        {
            return $"*** (len {trimmed.Length})";
        }

        return $"{trimmed[..2]}…{trimmed[^2..]} (len {trimmed.Length})";
    }

    private static string StripInvisibleChars(string input)
    {
        if (string.IsNullOrEmpty(input)) return string.Empty;
        var sb = new StringBuilder(input.Length);
        foreach (var rune in input.EnumerateRunes())
        {
            // Strip all Unicode format controls (zero-width, BiDi/LRM/RLM/ALM, soft hyphen,
            // tag characters, etc.), variation selectors, and the combining grapheme joiner.
            var value = rune.Value;
            if (Rune.GetUnicodeCategory(rune) == UnicodeCategory.Format ||
                (value >= 0xFE00 && value <= 0xFE0F) ||
                (value >= 0xE0100 && value <= 0xE01EF) ||
                value == 0x034F)
            {
                continue;
            }

            sb.Append(rune.ToString());
        }

        return sb.ToString();
    }

    private static Dictionary<string, CanonicalStablecoinInfo> BuildStablecoinRegistry()
    {
        var entries = new CanonicalStablecoinInfo[]
        {
            // Ethereum Mainnet (1)
            new("1", "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", "USDC", 6),
            new("1", "0xdac17f958d2ee523a2206206994597c13d831ec7", "USDT", 6),
            new("1", "0x6b175474e89094c44da98b954eedeac495271d0f", "DAI", 18),
            new("1", "0xdc035d45d973e3ec169d2276ddab16f1e407384f", "USDS", 18),
            new("1", "0x6c3ea9036406852006290770bedfcaba0e23a0e8", "PYUSD", 6),
            // Base (8453) — primary x402 settlement rail
            new("8453", "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", "USDC", 6),
            new("8453", "0xd9aaec86b65d86f6a7b5b1b0c42ffa531710b6ca", "USDbC", 6),
            new("8453", "0x50c5725949a6f0c72e6c4a641f24049a917db0cb", "DAI", 18),
            // Arbitrum One (42161)
            new("42161", "0xaf88d065e77c8cc2239327c5edb3a432268e5831", "USDC", 6),
            new("42161", "0xfd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9", "USDT", 6),
            new("42161", "0xda10009cbd5d07dd0cecc66161fc93d7c9000da1", "DAI", 18),
            // Optimism (10)
            new("10", "0x0b2c639c533813f4aa9d7837caf62653d097ff85", "USDC", 6),
            new("10", "0x94b008aa00579c1307b0ef2c499ad98a8ce58e58", "USDT", 6),
            // Polygon (137)
            new("137", "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359", "USDC", 6),
            new("137", "0xc2132d05d31c914a87c6611c10748aeb04b58e8f", "USDT", 6),
            // Solana Mainnet
            new("solana", "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", "USDC", 6),
            new("solana", "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB", "USDT", 6),
        };

        var dict = new Dictionary<string, CanonicalStablecoinInfo>(StringComparer.OrdinalIgnoreCase);
        foreach (var e in entries)
        {
            dict[$"{e.ChainId}:{e.ContractAddress}"] = e;
        }

        return dict;
    }

    private static Dictionary<string, CanonicalStablecoinInfo> BuildStablecoinAddressIndex()
    {
        var dict = new Dictionary<string, CanonicalStablecoinInfo>(StringComparer.OrdinalIgnoreCase);
        foreach (var e in CanonicalStablecoinsByKey.Values)
        {
            dict.TryAdd(e.ContractAddress, e);
        }

        return dict;
    }

    private static readonly string[] CalldataFieldNames = ["data", "calldata", "input"];
    private static readonly string[] AmountFieldNames = ["amount", "value", "maxAmountRequired", "max_amount_required", "amount_units", "lamports", "wei"];
    private static readonly string[] UsdAmountFieldNames = ["amount_usd", "usd_amount", "usd", "amountUsd"];

    private static bool HasRawTransactionArgument(JsonElement element, int depth)
    {
        if (depth > 32)
        {
            return false;
        }

        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var property in element.EnumerateObject())
            {
                if (RawTransactionArgNames.Contains(property.Name) &&
                    property.Value.ValueKind == JsonValueKind.String &&
                    !string.IsNullOrWhiteSpace(property.Value.GetString()))
                {
                    return true;
                }

                if (HasRawTransactionArgument(property.Value, depth + 1))
                {
                    return true;
                }
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                if (HasRawTransactionArgument(item, depth + 1))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool TryFindPaymentFieldAmbiguity(JsonElement root, out string reason)
    {
        reason = string.Empty;
        if (CollectConflictingStringValues(root, CalldataFieldNames, normalizeHex: true, new HashSet<string>(StringComparer.OrdinalIgnoreCase), 0))
        {
            reason = "Blocked payment arguments with multiple conflicting calldata field/array values (fail-closed).";
            return true;
        }

        if (CollectConflictingScalarValues(root, AmountFieldNames, new HashSet<string>(StringComparer.Ordinal), 0))
        {
            reason = "Blocked payment arguments with multiple conflicting amount field/array values (fail-closed).";
            return true;
        }

        if (CollectConflictingScalarValues(root, UsdAmountFieldNames, new HashSet<string>(StringComparer.Ordinal), 0))
        {
            reason = "Blocked payment arguments with multiple conflicting USD amount field/array values (fail-closed).";
            return true;
        }

        if (CollectConflictingScalarValues(root, MppCapFieldNames, new HashSet<string>(StringComparer.Ordinal), 0))
        {
            reason = "Blocked payment arguments with multiple conflicting Stripe MPP session cap field/array values (fail-closed).";
            return true;
        }

        if (CollectConflictingScalarValues(root, EscrowBudgetAliasNames, new HashSet<string>(StringComparer.Ordinal), 0))
        {
            reason = "Blocked payment arguments with multiple conflicting ERC-8183 budget field/array values (fail-closed).";
            return true;
        }

        if (CollectConflictingScalarValues(root, EscrowExpiryAliasNames, new HashSet<string>(StringComparer.Ordinal), 0))
        {
            reason = "Blocked payment arguments with multiple conflicting expiry/TTL field/array values (fail-closed).";
            return true;
        }

        if (CollectConflictingNormalizedScalarValues(root, EscrowEvaluatorNames, new HashSet<string>(StringComparer.OrdinalIgnoreCase), 0))
        {
            reason = "Blocked payment arguments with multiple conflicting evaluator field/array values (fail-closed).";
            return true;
        }

        if (CollectConflictingNormalizedScalarValues(root, EscrowProviderAddressNames, new HashSet<string>(StringComparer.OrdinalIgnoreCase), 0))
        {
            reason = "Blocked payment arguments with multiple conflicting provider field/array values (fail-closed).";
            return true;
        }

        if (CollectConflictingNormalizedScalarValues(root, EscrowHookNames, new HashSet<string>(StringComparer.OrdinalIgnoreCase), 0))
        {
            reason = "Blocked payment arguments with multiple conflicting hook field/array values (fail-closed).";
            return true;
        }

        return false;
    }

    private static bool CollectConflictingStringValues(JsonElement element, string[] names, bool normalizeHex, HashSet<string> seen, int depth)
    {
        if (depth > 32) return false;
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in element.EnumerateObject())
            {
                if (prop.Value.ValueKind == JsonValueKind.String)
                {
                    foreach (var name in names)
                    {
                        if (string.Equals(name, prop.Name, StringComparison.OrdinalIgnoreCase))
                        {
                            var raw = StripInvisibleChars(prop.Value.GetString() ?? string.Empty).Trim();
                            if (raw.Length > 0 && (!normalizeHex || HexDataRegex.IsMatch(raw)))
                            {
                                seen.Add(normalizeHex ? raw.ToLowerInvariant() : raw);
                                if (seen.Count > 1) return true;
                            }
                            break;
                        }
                    }
                }

                if (CollectConflictingStringValues(prop.Value, names, normalizeHex, seen, depth + 1)) return true;
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                if (CollectConflictingStringValues(item, names, normalizeHex, seen, depth + 1)) return true;
            }
        }

        return false;
    }

    private static bool CollectConflictingScalarValues(JsonElement element, string[] names, HashSet<string> seen, int depth)
    {
        if (depth > 32) return false;
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in element.EnumerateObject())
            {
                string? value = null;
                if (prop.Value.ValueKind == JsonValueKind.String)
                {
                    value = prop.Value.GetString();
                }
                else if (prop.Value.ValueKind == JsonValueKind.Number)
                {
                    value = prop.Value.GetRawText();
                }

                if (value is not null)
                {
                    foreach (var name in names)
                    {
                        if (string.Equals(name, prop.Name, StringComparison.OrdinalIgnoreCase))
                        {
                            var clean = StripInvisibleChars(value).Trim();
                            if (clean.Length > 0)
                            {
                                seen.Add(clean);
                                if (seen.Count > 1) return true;
                            }
                            break;
                        }
                    }
                }

                if (CollectConflictingScalarValues(prop.Value, names, seen, depth + 1)) return true;
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                if (CollectConflictingScalarValues(item, names, seen, depth + 1)) return true;
            }
        }

        return false;
    }

    private static bool CollectConflictingNormalizedScalarValues(JsonElement element, string[] names, HashSet<string> seen, int depth)
    {
        if (depth > 32) return false;
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in element.EnumerateObject())
            {
                string? value = null;
                if (prop.Value.ValueKind == JsonValueKind.String)
                {
                    value = prop.Value.GetString();
                }
                else if (prop.Value.ValueKind == JsonValueKind.Number)
                {
                    value = prop.Value.GetRawText();
                }

                if (value is not null)
                {
                    foreach (var name in names)
                    {
                        if (string.Equals(name, prop.Name, StringComparison.OrdinalIgnoreCase))
                        {
                            var clean = NormalizeAddress(value);
                            if (clean.Length > 0)
                            {
                                seen.Add(clean);
                                if (seen.Count > 1) return true;
                            }
                            break;
                        }
                    }
                }

                if (prop.Value.ValueKind is JsonValueKind.Object or JsonValueKind.Array &&
                    CollectConflictingNormalizedScalarValues(prop.Value, names, seen, depth + 1))
                {
                    return true;
                }
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                if (CollectConflictingNormalizedScalarValues(item, names, seen, depth + 1)) return true;
            }
        }

        return false;
    }
}
