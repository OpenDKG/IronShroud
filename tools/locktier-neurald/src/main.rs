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
use std::time::Instant;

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

struct Engine {
    encoder: Session,
    state_step: Session,
    tokenizer: Tokenizer,
    calibration: CalibrationConfig,
    families: Vec<String>,
    concepts: Vec<String>,
    states: LruCache<String, Vec<f32>>,
    emb_history: LruCache<String, VecDeque<(Vec<u8>, f32, f32)>>,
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

fn sha256_file_hex(path: &Path) -> Result<String, String> {
    let mut f = fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn check_no_symlink(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("refusing symlinked path: {}", path.display()));
    }
    Ok(())
}

fn verify_bundle(bundle_dir: &Path) -> Result<(ManifestPayload, CalibrationConfig), String> {
    check_no_symlink(bundle_dir)?;
    let manifest_path = bundle_dir.join("manifest.json");
    check_no_symlink(&manifest_path)?;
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
    if payload.expires_utc.trim().len() < 10 {
        return Err("manifest missing valid expiresUtc".to_string());
    }

    for required in [
        "event_encoder_int8.onnx",
        "entity_state_int8.onnx",
        "tokenizer.json",
        "calibration.json",
    ] {
        let entry = payload
            .files
            .get(required)
            .ok_or_else(|| format!("manifest missing required file {required}"))?;
        let file_path = bundle_dir.join(required);
        check_no_symlink(&file_path)?;
        let actual_len = fs::metadata(&file_path)
            .map_err(|e| format!("stat {required}: {e}"))?
            .len();
        if actual_len != entry.bytes {
            return Err(format!("size mismatch for {required}: expected {}, got {actual_len}", entry.bytes));
        }
        let actual_hash = sha256_file_hex(&file_path)?;
        if !actual_hash.eq_ignore_ascii_case(&entry.sha256) {
            return Err(format!("SHA-256 mismatch for {required}"));
        }
    }

    let cal_raw = fs::read_to_string(bundle_dir.join("calibration.json"))
        .map_err(|e| format!("read calibration.json: {e}"))?;
    let cal: CalibrationConfig =
        serde_json::from_str(&cal_raw).map_err(|e| format!("parse calibration.json: {e}"))?;
    Ok((payload, cal))
}

fn sigmoid(x: f32) -> f32 {
    1.0 / (1.0 + (-x.clamp(-40.0, 40.0)).exp())
}

impl Engine {
    fn load(ort_env: &Environment, bundle_dir: &Path, threads: usize) -> Result<Self, String> {
        let (payload, cal) = verify_bundle(bundle_dir)?;

        let mut tokenizer = Tokenizer::from_file(bundle_dir.join("tokenizer.json"))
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
            .commit_from_file(bundle_dir.join("event_encoder_int8.onnx"))
            .map_err(|e| format!("load event_encoder_int8.onnx: {e}"))?;

        let state_step = Session::builder(ort_env)
            .map_err(|e| format!("ort builder: {e}"))?
            .with_optimization_level(GraphOptimizationLevel::Level3)
            .map_err(|e| format!("ort opt: {e}"))?
            .with_intra_threads(threads)
            .map_err(|e| format!("ort threads: {e}"))?
            .with_inter_threads(1)
            .map_err(|e| format!("ort inter threads: {e}"))?
            .commit_from_file(bundle_dir.join("entity_state_int8.onnx"))
            .map_err(|e| format!("load entity_state_int8.onnx: {e}"))?;

        let cap = NonZeroUsize::new(cal.max_entities.clamp(64, 4096)).unwrap();
        Ok(Self {
            encoder,
            state_step,
            tokenizer,
            calibration: cal,
            families: payload.families,
            concepts: payload.concepts,
            states: LruCache::new(cap),
            emb_history: LruCache::new(cap),
            events_scored: 0,
            recent_latencies_ms: VecDeque::with_capacity(256),
        })
    }

    fn score(&mut self, req: ScoreRequest) -> Result<ScoreResponse, String> {
        if req.features.len() != self.calibration.num_features {
            return Err(format!(
                "features must have length {}, got {}",
                self.calibration.num_features,
                req.features.len()
            ));
        }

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

        let entity_key = req.entity_id.chars().take(128).collect::<String>();
        let clean_dt = if req.delta_t.is_finite() {
            req.delta_t.clamp(0.0, 86_400.0)
        } else {
            0.0
        };
        let (q_emb, q_scale) = quantize_embedding_i8(&emb_vec);
        if let Some(hist) = self.emb_history.get_mut(&entity_key) {
            if hist.len() >= EDGE_MAX_HISTORY_STEPS {
                hist.pop_front();
            }
            hist.push_back((q_emb, q_scale, clean_dt));
        } else {
            let mut hist = VecDeque::with_capacity(EDGE_MAX_HISTORY_STEPS);
            hist.push_back((q_emb, q_scale, clean_dt));
            self.emb_history.put(entity_key.clone(), hist);
        }

        let h_in_vec = self
            .states
            .get(&entity_key)
            .cloned()
            .unwrap_or_else(|| vec![0.0f32; STATE_FLOATS]);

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

        self.states.put(entity_key.clone(), h_out_vec);

        let temp = self.calibration.temperature.max(0.05);
        let risk_score = sigmoid(risk_logit / temp);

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
            advisory: risk_score >= self.calibration.advisory_threshold,
            high_confidence: risk_score >= self.calibration.high_confidence_threshold,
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

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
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
            _ => {
                i += 1;
            }
        }
    }

    let ort_env = if let Some(dylib_path) = ort_dylib {
        ort::init_from(dylib_path)
            .expect("failed to initialize ONNX Runtime from ORT_DYLIB_PATH")
            .build()
            .expect("failed to build ONNX Runtime environment")
    } else {
        // Look for onnxruntime next to the binary or bundle directory.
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
            ort::init_from(candidate)
                .expect("failed to initialize ONNX Runtime from sibling library")
                .build()
                .expect("failed to build ONNX Runtime environment")
        } else {
            ort::init()
                .build()
                .expect("failed to build ONNX Runtime environment")
        }
    };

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
                    eng.states.pop(&rr.entity_id);
                    eng.emb_history.pop(&rr.entity_id);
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
