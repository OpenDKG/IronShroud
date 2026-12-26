// SPDX-License-Identifier: GPL-3.0-or-later
//! LockTier Neural Guard (`locktier-neurald`) — 100% local CPU ONNX behavioral sidecar.
//! - Verifies ECDSA P-256 signed `manifest.json` + SHA-256 of every model file before load.
//! - Strict loopback (`127.0.0.1`) + constant-time `X-LockTier-Neural-Token` auth + Origin/Host guard.
//! - Bounded LRU state table (max 4,096 entities x 2 KB = 8 MB max state RAM).
#![cfg_attr(windows, windows_subsystem = "windows")]

use std::collections::{BTreeMap, VecDeque};
use std::env;
use std::fs;
use std::io::Read;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use lru::LruCache;
use ort::environment::Environment;
use ort::session::{builder::GraphOptimizationLevel, Session};
use ort::value::Tensor;
use p256::ecdsa::{signature::Verifier, DerSignature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tiny_http::{Header, Method, Response, Server, StatusCode};
use tokenizers::Tokenizer;

const EMBEDDED_PUBLIC_KEY_PEM: &str = "-----BEGIN PUBLIC KEY-----\n\
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIT0SW1rPB7+/ywMWpbjoP0NfCu/m\n\
5cXqdqaBuz8NXfmde9nGtszBp7cY/CMjReeINjclzoL/p4djzAqivxDjIg==\n\
-----END PUBLIC KEY-----";

const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
const MIN_MODEL_VERSION: (u32, u32, u32) = (1, 1, 0);
// Reserve 25% of the bounded state table for entities that crossed an alert threshold.
const ACTIVE_STATE_SHARE: usize = 4;
const GRU_LAYERS: usize = 2;
const GRU_HIDDEN: usize = 256;
const STATE_FLOATS: usize = GRU_LAYERS * GRU_HIDDEN; // 512 f32 = 2,048 bytes per entity
const EDGE_MAX_HISTORY_STEPS: usize = 12;
const EDGE_ESCALATION_THRESHOLD: f32 = 0.35;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignedManifest {
    payload: serde_json::Value,
    signature_alg: String,
    signature_base64: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ManifestPayload {
    schema_version: String,
    model_version: String,
    expires_utc: String,
    families: Vec<String>,
    concepts: Vec<String>,
    files: BTreeMap<String, ManifestFileEntry>,
}

#[derive(Deserialize)]
struct ManifestFileEntry {
    sha256: String,
    bytes: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CalibrationConfig {
    model_version: String,
    temperature: f32,
    advisory_threshold: f32,
    high_confidence_threshold: f32,
    max_entities: usize,
    max_text_tokens: usize,
    num_features: usize,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScoreRequest {
    entity_id: String,
    #[serde(default)]
    canonical_text: String,
    features: Vec<f32>,
    #[serde(default)]
    delta_t: f32,
    #[serde(default)]
    input_ids: Option<Vec<i64>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EscalationPayload {
    encoder_version: String,
    embeddings_base64: String,
    scales: Vec<f32>,
    dts: Vec<f32>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ScoreResponse {
    risk_score: f32,
    advisory: bool,
    high_confidence: bool,
    family: String,
    concepts: Vec<String>,
    latency_ms: f32,
    #[serde(skip_serializing_if = "Option::is_none")]
    escalation_payload: Option<EscalationPayload>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResetRequest {
    entity_id: String,
}

#[derive(Deserialize)]
struct GoldenVector {
    index: usize,
    first_step_input_ids: Vec<i64>,
    first_step_feats: Vec<f32>,
    first_step_dt: f32,
    first_step_prob: f32,
}

struct EntityStates {
    active: LruCache<String, Vec<f32>>,
    passive: LruCache<String, Vec<f32>>,
}

impl EntityStates {
    fn new(total_capacity: usize) -> Self {
        let total = total_capacity.max(2);
        let active_cap = (total / ACTIVE_STATE_SHARE).max(1);
        let passive_cap = total - active_cap;
        Self {
            active: LruCache::new(NonZeroUsize::new(active_cap).unwrap()),
            passive: LruCache::new(NonZeroUsize::new(passive_cap).unwrap()),
        }
    }

    fn get(&mut self, key: &str) -> Option<&Vec<f32>> {
        if self.active.peek(key).is_some() {
            return self.active.get(key);
        }
        self.passive.get(key)
    }

    fn insert(&mut self, key: String, value: Vec<f32>, active: bool) {
        if active {
            self.passive.pop(&key);
            self.active.put(key, value);
        } else if self.active.peek(&key).is_some() {
            self.active.put(key, value);
        } else {
            self.passive.put(key, value);
        }
    }

    fn remove(&mut self, key: &str) {
        self.active.pop(key);
        self.passive.pop(key);
    }

    fn len(&self) -> usize {
        self.active.len() + self.passive.len()
    }
}

type EmbHistoryStep = (Vec<u8>, f32, f32);

/// Bounded embedding history with a reserved active tier so a flood of passive entity IDs
/// cannot evict an alerting/escalation candidate's sequence before Stage-2 extraction.
struct EntityHistory {
    active: LruCache<String, VecDeque<EmbHistoryStep>>,
    passive: LruCache<String, VecDeque<EmbHistoryStep>>,
}

impl EntityHistory {
    fn new(total_capacity: usize) -> Self {
        let total = total_capacity.max(2);
        let active_cap = (total / ACTIVE_STATE_SHARE).max(1);
        let passive_cap = total - active_cap;
        Self {
            active: LruCache::new(NonZeroUsize::new(active_cap).unwrap()),
            passive: LruCache::new(NonZeroUsize::new(passive_cap).unwrap()),
        }
    }

    fn push_step(
        &mut self,
        key: String,
        q_emb: Vec<u8>,
        scale: f32,
        dt: f32,
        active: bool,
        max_steps: usize,
    ) {
        let in_active = self.active.peek(&key).is_some();
        if active || in_active {
            let existing = self.active.pop(&key).or_else(|| self.passive.pop(&key));
            let mut hist = existing.unwrap_or_else(|| VecDeque::with_capacity(max_steps));
            if hist.len() >= max_steps {
                hist.pop_front();
            }
            hist.push_back((q_emb, scale, dt));
            self.active.put(key, hist);
        } else if let Some(hist) = self.passive.get_mut(&key) {
            if hist.len() >= max_steps {
                hist.pop_front();
            }
            hist.push_back((q_emb, scale, dt));
        } else {
            let mut hist = VecDeque::with_capacity(max_steps);
            hist.push_back((q_emb, scale, dt));
            self.passive.put(key, hist);
        }
    }

    fn get(&mut self, key: &str) -> Option<&VecDeque<EmbHistoryStep>> {
        if self.active.peek(key).is_some() {
            return self.active.get(key);
        }
        self.passive.get(key)
    }

    fn remove(&mut self, key: &str) {
        self.active.pop(key);
        self.passive.pop(key);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.active.len() + self.passive.len()
    }
}

struct Engine {
    encoder: Session,
    state_step: Session,
    tokenizer: Tokenizer,
    calibration: CalibrationConfig,
    families: Vec<String>,
    concepts: Vec<String>,
    states: EntityStates,
    emb_history: EntityHistory,
    events_scored: u64,
    recent_latencies_ms: VecDeque<f32>,
}

fn quantize_embedding_i8(emb: &[f32]) -> (Vec<u8>, f32) {
    let mut max_abs: f32 = 0.0;
    for &v in emb {
        let a = if v.is_finite() { v.abs() } else { 0.0 };
        if a > max_abs {
            max_abs = a;
        }
    }
    let scale = if max_abs > 1e-8 { max_abs / 127.0 } else { 1.0 };
    let mut out = Vec::with_capacity(emb.len());
    for &v in emb {
        let clean = if v.is_finite() { v } else { 0.0 };
        let q = (clean / scale).round().clamp(-127.0, 127.0) as i8;
        out.push(q as u8);
    }
    (out, scale)
}

fn canonicalize_json_value(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Null => "null".to_string(),
        serde_json::Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::String(s) => serde_json::to_string(s).unwrap(),
        serde_json::Value::Array(arr) => {
            let items: Vec<String> = arr.iter().map(canonicalize_json_value).collect();
            format!("[{}]", items.join(","))
        }
        serde_json::Value::Object(map) => {
            let sorted: BTreeMap<&String, &serde_json::Value> = map.iter().collect();
            let items: Vec<String> = sorted
                .into_iter()
                .map(|(k, val)| format!("{}:{}", serde_json::to_string(k).unwrap(), canonicalize_json_value(val)))
                .collect();
            format!("{{{}}}", items.join(","))
        }
    }
}

fn check_no_symlink(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("refusing symlinked path: {}", path.display()));
    }
    Ok(())
}

fn parse_model_version(version: &str) -> Option<(u32, u32, u32)> {
    if version.is_empty() || version.len() > 16 {
        return None;
    }
    let parts: Vec<&str> = version.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let mut nums = [0u32; 3];
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() || part.len() > 5 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        nums[i] = part.parse::<u32>().ok()?;
    }
    Some((nums[0], nums[1], nums[2]))
}

fn is_supported_model_version(version: &str) -> bool {
    parse_model_version(version).map(|v| v >= MIN_MODEL_VERSION).unwrap_or(false)
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn parse_rfc3339_unix(value: &str) -> Option<i64> {
    let s = value.trim();
    if s.len() < 20 || !s.is_ascii() {
        return None;
    }
    let b = s.as_bytes();
    if b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b't') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    let hour: u32 = s[11..13].parse().ok()?;
    let minute: u32 = s[14..16].parse().ok()?;
    let second: u32 = s[17..19].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let mut rest = &s[19..];
    if let Some(stripped) = rest.strip_prefix('.') {
        let digits = stripped.bytes().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 {
            return None;
        }
        rest = &stripped[digits..];
    }
    let offset_secs: i64 = if rest.eq_ignore_ascii_case("Z") {
        0
    } else if rest.len() == 6 && (rest.starts_with('+') || rest.starts_with('-')) && rest.as_bytes()[3] == b':' {
        let sign = if rest.starts_with('-') { -1 } else { 1 };
        let oh: i64 = rest[1..3].parse().ok()?;
        let om: i64 = rest[4..6].parse().ok()?;
        if oh > 23 || om > 59 {
            return None;
        }
        sign * (oh * 3600 + om * 60)
    } else {
        return None;
    };
    Some(days_from_civil(year, month, day) * 86_400 + hour as i64 * 3_600 + minute as i64 * 60 + second as i64 - offset_secs)
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn required_file<'a>(payload: &'a ManifestPayload, name: &str) -> Result<&'a ManifestFileEntry, String> {
    payload
        .files
        .get(name)
        .ok_or_else(|| format!("manifest missing required file {name}"))
}

fn read_verified_file(bundle_dir: &Path, name: &str, entry: &ManifestFileEntry) -> Result<Vec<u8>, String> {
    let file_path = bundle_dir.join(name);
    check_no_symlink(&file_path)?;
    let bytes = fs::read(&file_path).map_err(|e| format!("read {name}: {e}"))?;
    if bytes.len() as u64 != entry.bytes {
        return Err(format!("size mismatch for {name}: expected {}, got {}", entry.bytes, bytes.len()));
    }
    let actual_hash = hex::encode(Sha256::digest(&bytes));
    if !actual_hash.eq_ignore_ascii_case(entry.sha256.trim()) {
        return Err(format!("SHA-256 mismatch for {name}"));
    }
    Ok(bytes)
}

struct VerifiedBundle {
    payload: ManifestPayload,
    calibration: CalibrationConfig,
    tokenizer_bytes: Vec<u8>,
    encoder_onnx: Vec<u8>,
    state_onnx: Vec<u8>,
}

fn verify_bundle(bundle_dir: &Path) -> Result<VerifiedBundle, String> {
    check_no_symlink(bundle_dir)?;
    let manifest_path = bundle_dir.join("manifest.json");
    check_no_symlink(&manifest_path)?;
    let manifest_meta = fs::metadata(&manifest_path).map_err(|e| format!("stat manifest.json: {e}"))?;
    if manifest_meta.len() > MAX_MANIFEST_BYTES {
        return Err("manifest.json exceeds maximum supported size".to_string());
    }
    let raw = fs::read_to_string(&manifest_path).map_err(|e| format!("read manifest.json: {e}"))?;
    let signed: SignedManifest = serde_json::from_str(&raw).map_err(|e| format!("parse manifest.json: {e}"))?;
    if signed.signature_alg != "ECDSA-P256-SHA256" {
        return Err(format!("unsupported signatureAlg: {}", signed.signature_alg));
    }

    let verifying_key = VerifyingKey::from_public_key_pem(EMBEDDED_PUBLIC_KEY_PEM)
        .map_err(|e| format!("embedded public key error: {e}"))?;
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(signed.signature_base64.trim())
        .map_err(|e| format!("decode signatureBase64: {e}"))?;
    let sig = DerSignature::from_bytes(&sig_bytes).map_err(|e| format!("parse DER signature: {e}"))?;
    let canonical = canonicalize_json_value(&signed.payload);
    verifying_key
        .verify(canonical.as_bytes(), &sig)
        .map_err(|_| "manifest ECDSA P-256 signature verification FAILED".to_string())?;

    let payload: ManifestPayload =
        serde_json::from_value(signed.payload).map_err(|e| format!("decode manifest payload: {e}"))?;
    if payload.schema_version != "1" {
        return Err(format!("unsupported schemaVersion: {}", payload.schema_version));
    }
    if !is_supported_model_version(&payload.model_version) {
        return Err(format!("unsupported or downgraded modelVersion: {}", payload.model_version));
    }
    let expires_unix = parse_rfc3339_unix(&payload.expires_utc)
        .ok_or_else(|| "manifest missing valid expiresUtc".to_string())?;
    if now_unix_secs() > expires_unix {
        return Err(format!("manifest expired at {}", payload.expires_utc.trim()));
    }

    // Read, hash, and parse the exact same in-memory bytes that are later loaded, so a
    // path swap between verification and model load cannot substitute unverified artifacts.
    let encoder_onnx = read_verified_file(bundle_dir, "event_encoder_int8.onnx", required_file(&payload, "event_encoder_int8.onnx")?)?;
    let state_onnx = read_verified_file(bundle_dir, "entity_state_int8.onnx", required_file(&payload, "entity_state_int8.onnx")?)?;
    let tokenizer_bytes = read_verified_file(bundle_dir, "tokenizer.json", required_file(&payload, "tokenizer.json")?)?;
    let calibration_bytes = read_verified_file(bundle_dir, "calibration.json", required_file(&payload, "calibration.json")?)?;
    let cal: CalibrationConfig =
        serde_json::from_slice(&calibration_bytes).map_err(|e| format!("parse calibration.json: {e}"))?;
    Ok(VerifiedBundle {
        payload,
        calibration: cal,
        tokenizer_bytes,
        encoder_onnx,
        state_onnx,
    })
}

fn sigmoid(x: f32) -> f32 {
    1.0 / (1.0 + (-x.clamp(-40.0, 40.0)).exp())
}

impl Engine {
    fn load(ort_env: &Environment, bundle_dir: &Path, threads: usize) -> Result<Self, String> {
        let VerifiedBundle {
            payload,
            calibration: cal,
            tokenizer_bytes,
            encoder_onnx,
            state_onnx,
        } = verify_bundle(bundle_dir)?;

        let mut tokenizer = Tokenizer::from_bytes(&tokenizer_bytes)
            .map_err(|e| format!("load tokenizer.json: {e}"))?;
        // Disable fixed padding so single-event inference uses real trimmed token length (~2 ms!).
        tokenizer.with_padding(None);

        let encoder = Session::builder(ort_env)
            .map_err(|e| format!("ort builder: {e}"))?
            .with_optimization_level(GraphOptimizationLevel::Level3)
            .map_err(|e| format!("ort opt: {e}"))?
            .with_intra_threads(threads)
            .map_err(|e| format!("ort threads: {e}"))?
            .with_inter_threads(1)
            .map_err(|e| format!("ort inter threads: {e}"))?
            .commit_from_memory(&encoder_onnx)
            .map_err(|e| format!("load event_encoder_int8.onnx: {e}"))?;

        let state_step = Session::builder(ort_env)
            .map_err(|e| format!("ort builder: {e}"))?
            .with_optimization_level(GraphOptimizationLevel::Level3)
            .map_err(|e| format!("ort opt: {e}"))?
            .with_intra_threads(threads)
            .map_err(|e| format!("ort threads: {e}"))?
            .with_inter_threads(1)
            .map_err(|e| format!("ort inter threads: {e}"))?
            .commit_from_memory(&state_onnx)
            .map_err(|e| format!("load entity_state_int8.onnx: {e}"))?;

        let cap = cal.max_entities.clamp(64, 4096);
        Ok(Self {
            encoder,
            state_step,
            tokenizer,
            calibration: cal,
            families: payload.families,
            concepts: payload.concepts,
            states: EntityStates::new(cap),
            emb_history: EntityHistory::new(cap),
            events_scored: 0,
            recent_latencies_ms: VecDeque::with_capacity(256),
        })
    }

    fn score(&mut self, req: ScoreRequest) -> Result<ScoreResponse, String> {
        validate_score_request(&req, self.calibration.num_features)?;

        let t0 = Instant::now();
        let mut ids: Vec<i64> = if let Some(explicit) = req.input_ids {
            explicit
        } else {
            let enc = self
                .tokenizer
                .encode(req.canonical_text.as_str(), false)
                .map_err(|e| format!("tokenize: {e}"))?;
            enc.get_ids().iter().map(|&x| x as i64).collect()
        };
        if ids.iter().any(|&id| id < 0) {
            return Err("input_ids must be non-negative token ids".to_string());
        }
        if ids.len() > self.calibration.max_text_tokens {
            ids.truncate(self.calibration.max_text_tokens);
        }
        while ids.len() < 8 {
            ids.push(0);
        }

        let seq_len = ids.len();
        let ids_tensor = Tensor::from_array(([1usize, seq_len], ids)).map_err(|e| format!("ids tensor: {e}"))?;
        let feat_tensor = Tensor::from_array(([1usize, self.calibration.num_features], req.features))
            .map_err(|e| format!("feats tensor: {e}"))?;

        let emb_vec: Vec<f32> = {
            let enc_out = self
                .encoder
                .run(ort::inputs!["input_ids" => ids_tensor, "feats" => feat_tensor])
                .map_err(|e| format!("encoder run: {e}"))?;
            let (_, emb_slice) = enc_out[0]
                .try_extract_tensor::<f32>()
                .map_err(|e| format!("extract embedding: {e}"))?;
            emb_slice.to_vec()
        };

        let entity_key = entity_key(&req.entity_id);
        let clean_dt = req.delta_t.clamp(0.0, 86_400.0);
        let h_in_vec = self
            .states
            .get(&entity_key)
            .cloned()
            .unwrap_or_else(|| vec![0.0f32; STATE_FLOATS]);

        let (q_emb, q_scale) = quantize_embedding_i8(&emb_vec);
        let emb_tensor = Tensor::from_array(([1usize, emb_vec.len()], emb_vec))
            .map_err(|e| format!("emb tensor: {e}"))?;
        let dt_tensor = Tensor::from_array(([1usize, 1usize], vec![clean_dt]))
            .map_err(|e| format!("dt tensor: {e}"))?;
        let h_tensor = Tensor::from_array(([GRU_LAYERS, 1usize, GRU_HIDDEN], h_in_vec))
            .map_err(|e| format!("h_in tensor: {e}"))?;

        let (risk_logit, fam_slice, conc_slice, h_out_vec) = {
            let st_out = self
                .state_step
                .run(ort::inputs!["embedding" => emb_tensor, "delta_t" => dt_tensor, "h_in" => h_tensor])
                .map_err(|e| format!("state_step run: {e}"))?;
            let (_, r) = st_out[0].try_extract_tensor::<f32>().map_err(|e| format!("risk: {e}"))?;
            let (_, f) = st_out[1].try_extract_tensor::<f32>().map_err(|e| format!("fam: {e}"))?;
            let (_, c) = st_out[2].try_extract_tensor::<f32>().map_err(|e| format!("conc: {e}"))?;
            let (_, ho) = st_out[3].try_extract_tensor::<f32>().map_err(|e| format!("h_out: {e}"))?;
            (r[0], f.to_vec(), c.to_vec(), ho.to_vec())
        };

        let temp = self.calibration.temperature.max(0.05);
        let risk_score = sigmoid(risk_logit / temp);
        let advisory = risk_score >= self.calibration.advisory_threshold;
        let high_confidence = risk_score >= self.calibration.high_confidence_threshold;
        self.states.insert(entity_key.clone(), h_out_vec, advisory || high_confidence);
        let history_active = advisory || high_confidence || risk_score >= EDGE_ESCALATION_THRESHOLD;
        self.emb_history.push_step(
            entity_key.clone(),
            q_emb,
            q_scale,
            clean_dt,
            history_active,
            EDGE_MAX_HISTORY_STEPS,
        );

        let mut best_fam_idx = 0usize;
        let mut best_fam_val = f32::NEG_INFINITY;
        for (i, &v) in fam_slice.iter().enumerate() {
            if v > best_fam_val {
                best_fam_val = v;
                best_fam_idx = i;
            }
        }
        let family = self
            .families
            .get(best_fam_idx)
            .cloned()
            .unwrap_or_else(|| "unknown".to_string());

        let mut active_concepts = Vec::new();
        for (i, &v) in conc_slice.iter().enumerate() {
            if sigmoid(v) >= 0.50 {
                if let Some(name) = self.concepts.get(i) {
                    active_concepts.push(name.clone());
                }
            }
        }

        let latency_ms = t0.elapsed().as_secs_f32() * 1000.0;
        self.events_scored += 1;
        if self.recent_latencies_ms.len() >= 256 {
            self.recent_latencies_ms.pop_front();
        }
        self.recent_latencies_ms.push_back(latency_ms);

        let escalation_payload = if risk_score >= EDGE_ESCALATION_THRESHOLD {
            self.emb_history.get(&entity_key).map(|hist| {
                let mut raw_bytes = Vec::with_capacity(hist.len() * 128);
                let mut scales = Vec::with_capacity(hist.len());
                let mut dts = Vec::with_capacity(hist.len());
                for (q, sc, dt) in hist.iter() {
                    raw_bytes.extend_from_slice(q);
                    scales.push(*sc);
                    dts.push(*dt);
                }
                EscalationPayload {
                    encoder_version: self.calibration.model_version.clone(),
                    embeddings_base64: base64::engine::general_purpose::STANDARD.encode(&raw_bytes),
                    scales,
                    dts,
                }
            })
        } else {
            None
        };

        Ok(ScoreResponse {
            risk_score,
            advisory,
            high_confidence,
            family,
            concepts: active_concepts,
            latency_ms,
            escalation_payload,
        })
    }

    fn p50_latency_ms(&self) -> f32 {
        if self.recent_latencies_ms.is_empty() {
            return 0.0;
        }
        let mut vals: Vec<f32> = self.recent_latencies_ms.iter().copied().collect();
        vals.sort_by(|a, b| a.total_cmp(b));
        vals[vals.len() / 2]
    }
}

fn entity_key(raw: &str) -> String {
    raw.chars().take(128).collect()
}

fn validate_score_request(req: &ScoreRequest, expected_features: usize) -> Result<(), String> {
    if req.features.len() != expected_features {
        return Err(format!(
            "features must have length {}, got {}",
            expected_features,
            req.features.len()
        ));
    }
    if req.features.iter().any(|v| !v.is_finite() || !(0.0..=1.0).contains(v)) {
        return Err("features must be finite values within [0, 1]".to_string());
    }
    if !req.delta_t.is_finite() || !(0.0..=1.0).contains(&req.delta_t) {
        return Err("deltaT must be a finite value within [0, 1]".to_string());
    }
    Ok(())
}

fn json_response(status: u16, body: String) -> Response<std::io::Cursor<Vec<u8>>> {
    Response::from_string(body)
        .with_status_code(StatusCode(status))
        .with_header(Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap())
        .with_header(Header::from_bytes(&b"Cache-Control"[..], &b"no-store"[..]).unwrap())
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().map(|p| p >= 1).unwrap_or(false)
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    if h == "127.0.0.1" || h == "localhost" || h == "[::1]" {
        return true;
    }
    if let Some(port) = h.strip_prefix("127.0.0.1:") {
        return is_valid_port(port);
    }
    if let Some(port) = h.strip_prefix("localhost:") {
        return is_valid_port(port);
    }
    if let Some(port) = h.strip_prefix("[::1]:") {
        return is_valid_port(port);
    }
    false
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut bundle_dir = PathBuf::from(".");
    let mut port: u16 = 18790;
    let mut threads: usize = 2;
    let mut token = env::var("LOCKTIER_NEURAL_TOKEN").unwrap_or_default();
    let mut ort_dylib = env::var("ORT_DYLIB_PATH").ok();
    let mut verify_golden: Option<PathBuf> = None;
    let mut check_ort = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!(
                    "locktier-neurald {} — Local CPU ONNX behavioral neural sidecar\n\
                     Usage: locktier-neurald --bundle <DIR> [--port <PORT>] [--threads <1..4>] [--ort-dylib <PATH>] [--verify-golden <JSONL>]",
                    env!("CARGO_PKG_VERSION")
                );
                return;
            }
            "--version" | "-V" => {
                println!("locktier-neurald {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--bundle" if i + 1 < args.len() => {
                bundle_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--port" if i + 1 < args.len() => {
                port = args[i + 1].parse().unwrap_or(18790);
                i += 2;
            }
            "--threads" if i + 1 < args.len() => {
                threads = args[i + 1].parse().unwrap_or(2).clamp(1, 4);
                i += 2;
            }
            "--ort-dylib" if i + 1 < args.len() => {
                ort_dylib = Some(args[i + 1].clone());
                i += 2;
            }
            "--verify-golden" if i + 1 < args.len() => {
                verify_golden = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--check-ort" => {
                check_ort = true;
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }

    let ort_env = if let Some(dylib_path) = ort_dylib {
        match ort::init_from(&dylib_path) {
            Ok(builder) => match builder.build() {
                Ok(env) => env,
                Err(err) => {
                    eprintln!("[locktier-neurald] FATAL: failed to build ONNX Runtime environment: {err}");
                    std::process::exit(4);
                }
            },
            Err(err) => {
                eprintln!(
                    "[locktier-neurald] FATAL: failed to initialize ONNX Runtime from '{}': {err}",
                    dylib_path
                );
                std::process::exit(4);
            }
        }
    } else {
        // Look for the bundled ONNX Runtime library next to the binary or bundle directory.
        let exe_dir = env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("."));
        #[cfg(target_os = "windows")]
        let lib_name = "onnxruntime.dll";
        #[cfg(target_os = "macos")]
        let lib_name = "libonnxruntime.dylib";
        #[cfg(all(unix, not(target_os = "macos")))]
        let lib_name = "libonnxruntime.so";

        let candidate = if bundle_dir.join(lib_name).exists() {
            bundle_dir.join(lib_name)
        } else {
            exe_dir.join(lib_name)
        };
        if candidate.exists() {
            match ort::init_from(&candidate) {
                Ok(builder) => match builder.build() {
                    Ok(env) => env,
                    Err(err) => {
                        eprintln!("[locktier-neurald] FATAL: failed to build ONNX Runtime environment: {err}");
                        std::process::exit(4);
                    }
                },
                Err(err) => {
                    eprintln!(
                        "[locktier-neurald] FATAL: failed to initialize ONNX Runtime from '{}': {err}. Ensure sibling Visual C++ runtime DLLs (vcruntime140.dll, vcruntime140_1.dll, msvcp140.dll, msvcp140_1.dll) are present.",
                        candidate.display()
                    );
                    std::process::exit(4);
                }
            }
        } else {
            #[cfg(target_os = "windows")]
            {
                // Never fall back to implicit LoadLibrary("onnxruntime.dll") on Windows:
                // Windows 11 ships an inbox System32\onnxruntime.dll stub without OrtGetApiBase.
                eprintln!(
                    "[locktier-neurald] FATAL: bundled {lib_name} not found in '{}' or '{}'. Reinstall LockTier or set ORT_DYLIB_PATH.",
                    exe_dir.display(),
                    bundle_dir.display()
                );
                std::process::exit(3);
            }
            #[cfg(not(target_os = "windows"))]
            ort::init()
                .build()
                .expect("failed to build ONNX Runtime environment")
        }
    };

    if check_ort {
        let _ = &ort_env;
        println!("locktier-neurald ort-ok");
        return;
    }

    let engine = match Engine::load(&ort_env, &bundle_dir, threads) {
        Ok(e) => e,
        Err(err) => {
            eprintln!("[locktier-neurald] FATAL bundle verification/load error: {err}");
            std::process::exit(2);
        }
    };

    if let Some(golden_path) = verify_golden {
        let mut eng = engine;
        let raw = fs::read_to_string(&golden_path).expect("read golden_vectors.json");
        let vectors: Vec<GoldenVector> = serde_json::from_str(&raw).expect("parse golden_vectors.json");
        let mut max_diff: f32 = 0.0;
        let mut total_ms: f32 = 0.0;
        for v in &vectors {
            let res = eng
                .score(ScoreRequest {
                    entity_id: format!("golden_{}", v.index),
                    canonical_text: String::new(),
                    features: v.first_step_feats.clone(),
                    delta_t: v.first_step_dt,
                    input_ids: Some(v.first_step_input_ids.clone()),
                })
                .expect("golden score failed");
            let diff = (res.risk_score - v.first_step_prob).abs();
            if diff > max_diff {
                max_diff = diff;
            }
            total_ms += res.latency_ms;
        }
        println!(
            "[golden-parity] vectors={} max_abs_diff={:.6} avg_latency_ms={:.3} p50_ms={:.3}",
            vectors.len(),
            max_diff,
            total_ms / (vectors.len().max(1) as f32),
            eng.p50_latency_ms()
        );
        if max_diff >= 1e-3 {
            eprintln!("[golden-parity] FAIL: max_abs_diff {max_diff} >= 1e-3");
            std::process::exit(3);
        }
        println!("[golden-parity] PASS (< 1e-3)");
        return;
    }

    if token.trim().len() < 16 {
        eprintln!("[locktier-neurald] FATAL: LOCKTIER_NEURAL_TOKEN must be >= 16 chars.");
        std::process::exit(4);
    }
    token = token.trim().to_string();

    let bind_addr = format!("127.0.0.1:{port}");
    let server = Server::http(&bind_addr).expect("bind 127.0.0.1");
    eprintln!(
        "[locktier-neurald] listening on http://{bind_addr} (model={}, threads={threads})",
        engine.calibration.model_version
    );

    let engine = Mutex::new(engine);
    for mut req in server.incoming_requests() {
        // Anti-DNS-rebinding & CSRF checks
        let has_origin = req
            .headers()
            .iter()
            .any(|h| h.field.equiv("Origin"));
        if has_origin {
            let _ = req.respond(json_response(403, r#"{"error":"origin forbidden"}"#.into()));
            continue;
        }
        let host_ok = req
            .headers()
            .iter()
            .find(|h| h.field.equiv("Host"))
            .map(|h| is_loopback_host(h.value.as_str()))
            .unwrap_or(false);
        if !host_ok {
            let _ = req.respond(json_response(403, r#"{"error":"invalid host"}"#.into()));
            continue;
        }

        let provided = req
            .headers()
            .iter()
            .find(|h| h.field.equiv("X-LockTier-Neural-Token"))
            .map(|h| h.value.as_str())
            .unwrap_or("");
        let auth_ok = provided.len() == token.len()
            && bool::from(provided.as_bytes().ct_eq(token.as_bytes()));
        if !auth_ok {
            let _ = req.respond(json_response(401, r#"{"error":"unauthorized"}"#.into()));
            continue;
        }

        let url = req.url().to_string();
        match (req.method(), url.as_str()) {
            (Method::Get, "/health") => {
                let eng = engine.lock().unwrap();
                let body = serde_json::json!({
                    "status": "ok",
                    "modelVersion": eng.calibration.model_version,
                    "eventsScored": eng.events_scored,
                    "trackedEntities": eng.states.len(),
                    "p50LatencyMs": eng.p50_latency_ms(),
                })
                .to_string();
                let _ = req.respond(json_response(200, body));
            }
            (Method::Post, "/score") => {
                let mut buf = Vec::new();
                let read_res = req
                    .as_reader()
                    .take((MAX_BODY_BYTES + 1) as u64)
                    .read_to_end(&mut buf);
                if read_res.is_err() || buf.len() > MAX_BODY_BYTES {
                    let _ = req.respond(json_response(413, r#"{"error":"payload too large"}"#.into()));
                    continue;
                }
                match serde_json::from_slice::<ScoreRequest>(&buf) {
                    Ok(score_req) => {
                        let mut eng = engine.lock().unwrap();
                        match eng.score(score_req) {
                            Ok(resp) => {
                                let _ = req.respond(json_response(200, serde_json::to_string(&resp).unwrap()));
                            }
                            Err(err) => {
                                let _ = req.respond(json_response(
                                    400,
                                    serde_json::json!({"error": err}).to_string(),
                                ));
                            }
                        }
                    }
                    Err(e) => {
                        let _ = req.respond(json_response(
                            400,
                            serde_json::json!({"error": format!("invalid json: {e}")}).to_string(),
                        ));
                    }
                }
            }
            (Method::Post, "/reset-entity") => {
                let mut buf = Vec::new();
                let _ = req.as_reader().take(4096).read_to_end(&mut buf);
                if let Ok(rr) = serde_json::from_slice::<ResetRequest>(&buf) {
                    let mut eng = engine.lock().unwrap();
                    let key = entity_key(&rr.entity_id);
                    eng.states.remove(&key);
                    eng.emb_history.remove(&key);
                    let _ = req.respond(json_response(200, r#"{"ok":true}"#.into()));
                } else {
                    let _ = req.respond(json_response(400, r#"{"error":"invalid json"}"#.into()));
                }
            }
            _ => {
                let _ = req.respond(json_response(404, r#"{"error":"not found"}"#.into()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn score_request(features: Vec<f32>, delta_t: f32) -> ScoreRequest {
        ScoreRequest {
            entity_id: "e".to_string(),
            canonical_text: String::new(),
            features,
            delta_t,
            input_ids: None,
        }
    }

    #[test]
    fn loopback_host_accepts_only_loopback_names() {
        for ok in ["127.0.0.1", "127.0.0.1:18897", "localhost", "LOCALHOST:18897", "[::1]", "[::1]:18897"] {
            assert!(is_loopback_host(ok), "expected accepted host: {ok}");
        }
        for bad in [
            "",
            "evil.example",
            "evil.example:18897",
            "127.0.0.1.evil.example",
            "localhost.evil.example",
            "127.0.0.1:0",
            "127.0.0.1:99999",
            "127.0.0.1:abc",
            "127.0.0.2:18897",
            "user@127.0.0.1",
            "127.0.0.1, evil.example",
        ] {
            assert!(!is_loopback_host(bad), "expected rejected host: {bad}");
        }
    }

    #[test]
    fn model_version_rejects_invalid_and_downgraded_values() {
        for ok in ["1.1.0", "1.1.1", "1.2.0", "2.0.0"] {
            assert!(is_supported_model_version(ok), "expected supported: {ok}");
        }
        for bad in ["", "0.0.1", "1.0.0", "1.0.9", "1.1", "1.1.0.0", "v1.1.0", "../model.onnx", "1.1.0-rc1", "99999999999999999999.1.0"] {
            assert!(!is_supported_model_version(bad), "expected rejected: {bad}");
        }
    }

    #[test]
    fn rfc3339_expiry_parser_handles_manifest_and_offsets() {
        assert_eq!(parse_rfc3339_unix("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_rfc3339_unix("2027-12-24T12:52:38.988942Z"), Some(1_829_652_758));
        assert_eq!(parse_rfc3339_unix("2027-12-24T14:52:38+02:00"), Some(1_829_652_758));
        assert_eq!(parse_rfc3339_unix("2027-12-24T12:52:38.1Z"), Some(1_829_652_758));
        for bad in ["", "1234567890", "2027-12-24", "not-a-timestamp", "2027-13-24T12:52:38Z", "2027-12-24T12:52:38"] {
            assert!(parse_rfc3339_unix(bad).is_none(), "expected invalid timestamp: {bad}");
        }
    }

    #[test]
    fn score_request_validation_rejects_out_of_range_and_non_finite_inputs() {
        let valid = vec![0.5f32; 32];
        assert!(validate_score_request(&score_request(valid.clone(), 0.25), 32).is_ok());
        assert!(validate_score_request(&score_request(vec![0.0; 31], 0.25), 32).is_err());

        for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -0.01, 1.01] {
            let mut features = valid.clone();
            features[0] = bad;
            assert!(validate_score_request(&score_request(features, 0.25), 32).is_err(), "feature {bad} must be rejected");
        }
        for bad_dt in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -0.1, 1.5] {
            assert!(validate_score_request(&score_request(valid.clone(), bad_dt), 32).is_err(), "deltaT {bad_dt} must be rejected");
        }
    }

    #[test]
    fn entity_key_truncation_matches_between_score_and_reset() {
        let raw = "x".repeat(300);
        let key = entity_key(&raw);
        assert_eq!(key.chars().count(), 128);
        assert_eq!(key, entity_key(&raw));
        assert_eq!(entity_key("short"), "short");
    }

    #[test]
    fn passive_entity_flood_cannot_evict_active_alert_state() {
        let mut states = EntityStates::new(40);
        let victim_state = vec![0.75f32; STATE_FLOATS];
        states.insert("victim".to_string(), victim_state.clone(), true);
        for i in 0..5000 {
            states.insert(format!("flood-{i}"), vec![0.0f32; 8], false);
            assert!(states.len() <= 40, "state table exceeded capacity");
        }
        assert_eq!(states.get("victim"), Some(&victim_state));
        assert!(states.len() <= 40);
        assert!(states.get("flood-4999").is_some());
        for i in 0..100 {
            states.insert(format!("active-{i}"), vec![0.5f32; 8], true);
            assert!(states.len() <= 40, "active overflow exceeded total capacity");
        }

        // Reset removes the entity regardless of which tier holds it.
        states.remove("victim");
        assert!(states.get("victim").is_none());
    }

    #[test]
    fn r111c_active_threat_emb_history_survives_passive_entity_flood() {
        let mut history = EntityHistory::new(40);
        for step in 0..3u8 {
            history.push_step(
                "victim".to_string(),
                vec![step + 7; 128],
                0.25,
                0.5,
                true,
                EDGE_MAX_HISTORY_STEPS,
            );
        }
        for i in 0..10_000 {
            history.push_step(
                format!("flood-{i}"),
                vec![0u8; 128],
                1.0,
                1.0,
                false,
                EDGE_MAX_HISTORY_STEPS,
            );
            assert!(history.len() <= 40, "embedding history exceeded capacity");
        }
        let victim = history.get("victim").expect("active threat embedding history was evicted by passive entity flood");
        assert_eq!(victim.len(), 3);
        assert_eq!(victim[0].0, vec![7u8; 128]);
        assert!(history.get("flood-9999").is_some());
        assert!(history.len() <= 40);

        // Active history stays trimmed to EDGE_MAX_HISTORY_STEPS.
        for step in 3..15u8 {
            history.push_step(
                "victim".to_string(),
                vec![step + 7; 128],
                0.25,
                0.5,
                true,
                EDGE_MAX_HISTORY_STEPS,
            );
        }
        let victim = history.get("victim").expect("active threat history missing after append");
        assert_eq!(victim.len(), EDGE_MAX_HISTORY_STEPS);
        assert_eq!(victim.front().unwrap().0[0], 10);
        assert_eq!(victim.back().unwrap().0[0], 21);
    }

    #[test]
    fn r111c_emb_history_promotion_reset_and_active_cap_are_bounded() {
        let mut history = EntityHistory::new(40);
        history.push_step("promote".to_string(), vec![1u8; 128], 0.2, 0.5, false, EDGE_MAX_HISTORY_STEPS);
        history.push_step("promote".to_string(), vec![2u8; 128], 0.2, 0.5, false, EDGE_MAX_HISTORY_STEPS);
        history.push_step("promote".to_string(), vec![3u8; 128], 0.2, 0.5, true, EDGE_MAX_HISTORY_STEPS);
        let promoted = history.get("promote").expect("promoted history missing");
        assert_eq!(promoted.len(), 3);
        assert_eq!(promoted[0].0[0], 1);
        assert_eq!(promoted[2].0[0], 3);
        history.remove("promote");
        assert!(history.get("promote").is_none());

        let mut active_flood = EntityHistory::new(20);
        for i in 0..100u8 {
            active_flood.push_step(format!("active-{i}"), vec![i; 128], 0.1, 0.5, true, EDGE_MAX_HISTORY_STEPS);
            assert!(active_flood.len() <= 20, "active embedding history exceeded total capacity");
        }
    }

    #[test]
    fn r111c_quantize_embedding_i8_bounds_and_wire_parity() {
        let emb = vec![
            1.0f32,
            -1.0,
            0.5,
            -0.5,
            0.0,
            f32::NAN,
            f32::INFINITY,
            f32::NEG_INFINITY,
        ];
        let (q, scale) = quantize_embedding_i8(&emb);
        assert_eq!(q.len(), emb.len());
        assert!(scale.is_finite() && scale > 0.0);
        assert!((scale - 1.0 / 127.0).abs() < 1e-8, "unexpected scale {scale}");
        for (i, &v) in emb.iter().enumerate() {
            let signed = q[i] as i8;
            assert!((-127..=127).contains(&(signed as i32)));
            let dequantized = signed as f32 * scale;
            let clean = if v.is_finite() { v } else { 0.0 };
            assert!(
                (dequantized - clean).abs() <= scale * 0.5 + 1e-6,
                "step {i} quantization error too large: {dequantized} vs {clean}"
            );
        }

        let (q_zero, scale_zero) = quantize_embedding_i8(&[0.0f32; 128]);
        assert_eq!(scale_zero, 1.0);
        assert!(q_zero.iter().all(|&b| b == 0));
        let (q_empty, scale_empty) = quantize_embedding_i8(&[]);
        assert!(q_empty.is_empty());
        assert_eq!(scale_empty, 1.0);

        // 12 x 128 wire payload: signed i8 bytes round-trip through base64 and serialized JSON
        // exposes only the four zero-PII escalation fields.
        let mut raw = Vec::new();
        let mut scales = Vec::new();
        let mut dts = Vec::new();
        for step in 0..EDGE_MAX_HISTORY_STEPS {
            let value = (step as f32 - 6.0) / 6.0;
            let (q_step, scale_step) = quantize_embedding_i8(&vec![value; 128]);
            raw.extend_from_slice(&q_step);
            scales.push(scale_step);
            dts.push(0.5f32);
        }
        assert_eq!(raw.len(), EDGE_MAX_HISTORY_STEPS * 128);
        let payload = EscalationPayload {
            encoder_version: "1.2.0".to_string(),
            embeddings_base64: base64::engine::general_purpose::STANDARD.encode(&raw),
            scales,
            dts,
        };
        let value = serde_json::to_value(&payload).unwrap();
        let obj = value.as_object().unwrap();
        assert_eq!(obj.len(), 4);
        for key in ["encoderVersion", "embeddingsBase64", "scales", "dts"] {
            assert!(obj.contains_key(key), "missing escalation field {key}");
        }
        let encoded = obj.get("embeddingsBase64").unwrap().as_str().unwrap();
        let decoded = base64::engine::general_purpose::STANDARD.decode(encoded).unwrap();
        assert_eq!(decoded, raw);
        let scales_json = obj.get("scales").unwrap().as_array().unwrap();
        assert_eq!(scales_json.len(), EDGE_MAX_HISTORY_STEPS);
        assert!(scales_json
            .iter()
            .all(|s| s.as_f64().map(|f| f.is_finite() && f > 0.0 && f <= 100.0).unwrap_or(false)));
    }

    #[test]
    fn verified_file_bytes_are_hashed_from_the_same_buffer() {
        let dir = std::env::temp_dir().join(format!("locktier-neural-r110b-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("artifact.bin");
        fs::write(&path, b"verified-bytes").unwrap();
        let entry = ManifestFileEntry {
            sha256: hex::encode(Sha256::digest(b"verified-bytes")),
            bytes: 14,
        };
        assert_eq!(read_verified_file(&dir, "artifact.bin", &entry).unwrap(), b"verified-bytes");
        fs::write(&path, b"tampered-bytes").unwrap();
        assert!(read_verified_file(&dir, "artifact.bin", &entry).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
