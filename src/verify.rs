//! Clean-room pure-Rust cryptographic PDF signature verifier (zero external crates):
//! - FIPS 180-4 SHA-256, SHA-384, and SHA-512
//! - ASN.1 DER / BER parser for CMS/PKCS#7 SignedData and embedded X.509 certificates
//! - PDF /ByteRange digest integrity verification and trailing shadow-byte detection
//! - Big-uint RSA PKCS#1 v1.5 modular exponentiation (`s^e mod n`) signature verification

use std::collections::BTreeMap;

use crate::pdf::{resolve_in, PdfDocument, PdfVal};
use crate::xray::json_escape;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestAlg {
    Sha256,
    Sha384,
    Sha512,
}

impl DigestAlg {
    pub fn as_str(&self) -> &'static str {
        match self {
            DigestAlg::Sha256 => "SHA-256",
            DigestAlg::Sha384 => "SHA-384",
            DigestAlg::Sha512 => "SHA-512",
        }
    }

    pub fn from_oid(oid: &str) -> Option<Self> {
        match oid {
            "2.16.840.1.101.3.4.2.1" => Some(DigestAlg::Sha256),
            "2.16.840.1.101.3.4.2.2" => Some(DigestAlg::Sha384),
            "2.16.840.1.101.3.4.2.3" => Some(DigestAlg::Sha512),
            _ => None,
        }
    }

    pub fn digest(&self, data: &[u8]) -> Vec<u8> {
        match self {
            DigestAlg::Sha256 => sha256(data).to_vec(),
            DigestAlg::Sha384 => sha384(data).to_vec(),
            DigestAlg::Sha512 => sha512(data).to_vec(),
        }
    }

    /// DER DigestInfo prefix for PKCS#1 v1.5 EMSA encoding (RFC 8017 section 9.2).
    fn digest_info_prefix(&self) -> &'static [u8] {
        match self {
            DigestAlg::Sha256 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x05, 0x00, 0x04, 0x20,
            ],
            DigestAlg::Sha384 => &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x02, 0x05, 0x00, 0x04, 0x30,
            ],
            DigestAlg::Sha512 => &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x03, 0x05, 0x00, 0x04, 0x40,
            ],
        }
    }
}

#[derive(Debug, Clone)]
pub struct X509CertInfo {
    pub subject: String,
    pub subject_cn: String,
    pub issuer: String,
    pub serial_hex: String,
    pub not_before: String,
    pub not_after: String,
    pub key_algorithm: String,
    pub rsa_modulus: Option<Vec<u8>>,
    pub rsa_exponent: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct SignatureResult {
    pub obj_id: u32,
    pub subfilter: String,
    pub signer_name: String,
    pub reason: String,
    pub byte_range: [usize; 4],
    pub covers_whole_file: bool,
    pub unsigned_trailing_bytes: usize,
    pub digest_algorithm: String,
    pub computed_digest_hex: String,
    pub claimed_digest_hex: String,
    pub digest_valid: bool,
    pub crypto_sig_valid: Option<bool>,
    pub signing_time: String,
    pub cert: Option<X509CertInfo>,
    pub status: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub file_bytes: usize,
    pub signatures: Vec<SignatureResult>,
    pub all_valid: bool,
}

/// Inspect and cryptographically verify all digital signatures in a PDF document.
pub fn verify_signatures(doc: &PdfDocument) -> VerifyReport {
    let mut results = Vec::new();
    let mut seen_objs = std::collections::BTreeSet::new();

    for (&id, val) in &doc.objects {
        walk_sig_dicts(id, val, &mut |obj_id, dict| {
            let is_sig = dict.get("Type").and_then(|v| v.as_name()) == Some("Sig")
                || (dict.contains_key("ByteRange") && dict.contains_key("Contents"));
            if !is_sig || !seen_objs.insert(obj_id) {
                return;
            }
            results.push(verify_one_signature(doc, obj_id, dict));
        });
    }

    let all_valid = !results.is_empty()
        && results.iter().all(|s| {
            s.digest_valid
                && s.covers_whole_file
                && s.crypto_sig_valid.unwrap_or(true)
                && s.status != "INVALID"
        });

    VerifyReport {
        file_bytes: doc.raw.len(),
        signatures: results,
        all_valid,
    }
}

fn walk_sig_dicts<'a, F: FnMut(u32, &'a BTreeMap<String, PdfVal>)>(
    id: u32,
    val: &'a PdfVal,
    f: &mut F,
) {
    match val {
        PdfVal::Dict(d) => {
            f(id, d);
            for v in d.values() {
                walk_sig_dicts(id, v, f);
            }
        }
        PdfVal::Stream { dict, .. } => {
            f(id, dict);
            for v in dict.values() {
                walk_sig_dicts(id, v, f);
            }
        }
        PdfVal::Array(arr) => {
            for v in arr {
                walk_sig_dicts(id, v, f);
            }
        }
        _ => {}
    }
}

fn verify_one_signature(
    doc: &PdfDocument,
    obj_id: u32,
    dict: &BTreeMap<String, PdfVal>,
) -> SignatureResult {
    let subfilter = dict
        .get("SubFilter")
        .and_then(|v| resolve_in(&doc.objects, v))
        .and_then(|v| v.as_name())
        .unwrap_or("unknown")
        .to_string();
    let signer_name = dict
        .get("Name")
        .and_then(|v| resolve_in(&doc.objects, v))
        .and_then(|v| v.as_text())
        .unwrap_or_default();
    let reason = dict
        .get("Reason")
        .and_then(|v| resolve_in(&doc.objects, v))
        .and_then(|v| v.as_text())
        .unwrap_or_default();

    let mut warnings = Vec::new();
    let mut byte_range = [0usize; 4];
    let mut br_ok = false;

    if let Some(arr) = dict
        .get("ByteRange")
        .and_then(|v| resolve_in(&doc.objects, v))
        .and_then(|v| v.as_array())
    {
        if arr.len() == 4 {
            let vals: Vec<Option<usize>> = arr
                .iter()
                .map(|v| v.as_i64().and_then(|n| usize::try_from(n).ok()))
                .collect();
            if let [Some(a), Some(b), Some(c), Some(d)] = vals[..] {
                byte_range = [a, b, c, d];
                if a == 0
                    && a.checked_add(b).map(|e1| e1 <= c).unwrap_or(false)
                    && c.checked_add(d)
                        .map(|e2| e2 <= doc.raw.len())
                        .unwrap_or(false)
                {
                    br_ok = true;
                } else {
                    warnings.push("invalid or out-of-bounds /ByteRange offsets".to_string());
                }
            }
        }
    } else {
        warnings.push("missing /ByteRange array".to_string());
    }

    let signed_end = byte_range[2].saturating_add(byte_range[3]);
    let unsigned_trailing_bytes = if br_ok {
        doc.raw.len().saturating_sub(signed_end)
    } else {
        doc.raw.len()
    };
    let covers_whole_file = br_ok && unsigned_trailing_bytes == 0;
    if br_ok && unsigned_trailing_bytes > 0 {
        warnings.push(format!(
            "{} unsigned trailing bytes after /ByteRange (potential incremental shadow modification)",
            unsigned_trailing_bytes
        ));
    }

    let contents = dict
        .get("Contents")
        .and_then(|v| resolve_in(&doc.objects, v))
        .and_then(|v| match v {
            PdfVal::Str(b) => Some(b.as_slice()),
            _ => None,
        });

    let Some(cms_raw) = contents else {
        warnings.push("missing /Contents PKCS#7 blob".to_string());
        return SignatureResult {
            obj_id,
            subfilter,
            signer_name,
            reason,
            byte_range,
            covers_whole_file,
            unsigned_trailing_bytes,
            digest_algorithm: "unknown".to_string(),
            computed_digest_hex: String::new(),
            claimed_digest_hex: String::new(),
            digest_valid: false,
            crypto_sig_valid: None,
            signing_time: String::new(),
            cert: None,
            status: "INVALID".to_string(),
            warnings,
        };
    };

    let cms = match parse_cms_signed_data(cms_raw) {
        Ok(c) => c,
        Err(e) => {
            warnings.push(format!("CMS/PKCS#7 parse error: {}", e));
            return SignatureResult {
                obj_id,
                subfilter,
                signer_name,
                reason,
                byte_range,
                covers_whole_file,
                unsigned_trailing_bytes,
                digest_algorithm: "unknown".to_string(),
                computed_digest_hex: String::new(),
                claimed_digest_hex: String::new(),
                digest_valid: false,
                crypto_sig_valid: None,
                signing_time: String::new(),
                cert: None,
                status: "INVALID".to_string(),
                warnings,
            };
        }
    };

    let digest_alg = cms.digest_alg;
    let digest_algorithm = digest_alg
        .map(|a| a.as_str().to_string())
        .unwrap_or_else(|| cms.digest_oid.clone());

    let mut signed_bytes = Vec::new();
    if br_ok {
        signed_bytes.extend_from_slice(&doc.raw[byte_range[0]..byte_range[0] + byte_range[1]]);
        signed_bytes.extend_from_slice(&doc.raw[byte_range[2]..byte_range[2] + byte_range[3]]);
    }

    let computed_digest = if br_ok {
        digest_alg.map(|a| a.digest(&signed_bytes))
    } else {
        None
    };

    let computed_digest_hex = computed_digest
        .as_deref()
        .map(hex_encode)
        .unwrap_or_default();
    let claimed_digest_hex = cms
        .message_digest
        .as_deref()
        .map(hex_encode)
        .unwrap_or_default();

    let digest_valid = match (&computed_digest, &cms.message_digest) {
        (Some(a), Some(b)) => ct_eq(a, b),
        _ => false,
    };
    if !digest_valid {
        warnings.push("computed /ByteRange digest does not match PKCS#7 messageDigest".to_string());
    }

    let cert = cms.certs.first().cloned();
    let crypto_sig_valid = match (digest_alg, &cert, &cms.signature) {
        (Some(alg), Some(c), Some(sig_bytes)) => {
            if let (Some(n), Some(e)) = (&c.rsa_modulus, &c.rsa_exponent) {
                let target_hash = if let Some(ref sa_inner) = cms.signed_attrs_inner {
                    // RFC 5652 section 5.4: replace [0] IMPLICIT tag (0xA0) with EXPLICIT SET OF tag (0x31)
                    let der_set = encode_der_tlv(0x31, sa_inner);
                    alg.digest(&der_set)
                } else {
                    computed_digest.clone().unwrap_or_default()
                };
                if target_hash.is_empty() {
                    None
                } else {
                    let ok = verify_rsa_pkcs1v15(sig_bytes, e, n, alg, &target_hash);
                    if !ok {
                        warnings.push(
                            "RSA PKCS#1 v1.5 cryptographic signature verification failed"
                                .to_string(),
                        );
                    }
                    Some(ok)
                }
            } else {
                None
            }
        }
        _ => None,
    };

    let signer_display = if !signer_name.is_empty() {
        signer_name
    } else {
        cert.as_ref()
            .map(|c| c.subject_cn.clone())
            .unwrap_or_default()
    };

    let status = if !digest_valid || crypto_sig_valid == Some(false) {
        "INVALID".to_string()
    } else if !covers_whole_file {
        "PARTIAL_COVERAGE".to_string()
    } else if crypto_sig_valid == Some(true) {
        "VALID_CRYPTO".to_string()
    } else {
        "VALID_DIGEST".to_string()
    };

    SignatureResult {
        obj_id,
        subfilter,
        signer_name: signer_display,
        reason,
        byte_range,
        covers_whole_file,
        unsigned_trailing_bytes,
        digest_algorithm,
        computed_digest_hex,
        claimed_digest_hex,
        digest_valid,
        crypto_sig_valid,
        signing_time: cms.signing_time,
        cert,
        status,
        warnings,
    }
}

pub fn format_verify_text(path: &str, rep: &VerifyReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "pdfsurgeon verify :: {} ({} bytes, {} signature(s))\n",
        path,
        rep.file_bytes,
        rep.signatures.len()
    ));
    if rep.signatures.is_empty() {
        out.push_str("NO SIGNATURES: no /Type /Sig or /ByteRange dictionaries found.\n");
        return out;
    }
    for (idx, s) in rep.signatures.iter().enumerate() {
        out.push_str(&format!(
            "  {}. [{}] obj={} subfilter=/{} digest={} digest_valid={} crypto_valid={} whole_file={}\n",
            idx + 1,
            s.status,
            s.obj_id,
            s.subfilter,
            s.digest_algorithm,
            s.digest_valid,
            s.crypto_sig_valid
                .map(|b| b.to_string())
                .unwrap_or_else(|| "n/a".to_string()),
            s.covers_whole_file
        ));
        if let Some(ref c) = s.cert {
            out.push_str(&format!(
                "     signer={} | issuer={} | key={} | valid={}..{}\n",
                c.subject, c.issuer, c.key_algorithm, c.not_before, c.not_after
            ));
        }
        if !s.computed_digest_hex.is_empty() {
            out.push_str(&format!(
                "     byterange={:?} computed={}...\n",
                s.byte_range,
                &s.computed_digest_hex[..s.computed_digest_hex.len().min(24)]
            ));
        }
        for w in &s.warnings {
            out.push_str(&format!("     WARN: {}\n", w));
        }
    }
    out
}

pub fn format_verify_json(path: &str, rep: &VerifyReport) -> String {
    let mut items = Vec::new();
    for s in &rep.signatures {
        let cert_json = match &s.cert {
            Some(c) => format!(
                "{{\"subject\":\"{}\",\"subject_cn\":\"{}\",\"issuer\":\"{}\",\"serial\":\"{}\",\"not_before\":\"{}\",\"not_after\":\"{}\",\"key_algorithm\":\"{}\"}}",
                json_escape(&c.subject),
                json_escape(&c.subject_cn),
                json_escape(&c.issuer),
                json_escape(&c.serial_hex),
                json_escape(&c.not_before),
                json_escape(&c.not_after),
                json_escape(&c.key_algorithm)
            ),
            None => "null".to_string(),
        };
        let warns: Vec<String> = s
            .warnings
            .iter()
            .map(|w| format!("\"{}\"", json_escape(w)))
            .collect();
        let crypto_json = match s.crypto_sig_valid {
            Some(true) => "true",
            Some(false) => "false",
            None => "null",
        };
        items.push(format!(
            "    {{\"obj_id\":{},\"status\":\"{}\",\"subfilter\":\"{}\",\"signer_name\":\"{}\",\"reason\":\"{}\",\"byte_range\":[{},{},{},{}],\"covers_whole_file\":{},\"unsigned_trailing_bytes\":{},\"digest_algorithm\":\"{}\",\"digest_valid\":{},\"crypto_sig_valid\":{},\"computed_digest\":\"{}\",\"claimed_digest\":\"{}\",\"signing_time\":\"{}\",\"cert\":{},\"warnings\":[{}]}}",
            s.obj_id,
            json_escape(&s.status),
            json_escape(&s.subfilter),
            json_escape(&s.signer_name),
            json_escape(&s.reason),
            s.byte_range[0],
            s.byte_range[1],
            s.byte_range[2],
            s.byte_range[3],
            s.covers_whole_file,
            s.unsigned_trailing_bytes,
            json_escape(&s.digest_algorithm),
            s.digest_valid,
            crypto_json,
            json_escape(&s.computed_digest_hex),
            json_escape(&s.claimed_digest_hex),
            json_escape(&s.signing_time),
            cert_json,
            warns.join(",")
        ));
    }
    format!(
        "{{\n  \"file\": \"{}\",\n  \"file_bytes\": {},\n  \"all_valid\": {},\n  \"signatures\": [\n{}\n  ]\n}}\n",
        json_escape(path),
        rep.file_bytes,
        rep.all_valid,
        items.join(",\n")
    )
}

// ============================================================================
// ASN.1 DER / BER Parser + CMS SignedData + X.509 Certificate Inspector
// ============================================================================

#[derive(Debug, Clone)]
struct DerNode<'a> {
    tag: u8,
    content: &'a [u8],
}

fn parse_der_node(input: &[u8]) -> Result<(DerNode<'_>, &[u8]), String> {
    if input.len() < 2 {
        return Err("truncated DER header".to_string());
    }
    let tag = input[0];
    let len_byte = input[1];
    if len_byte == 0x80 {
        // Indefinite length (BER): scan until EOC (0x00 0x00)
        let mut cursor = &input[2..];
        let start = cursor.as_ptr() as usize;
        while cursor.len() >= 2 && !(cursor[0] == 0x00 && cursor[1] == 0x00) {
            let (_, rest) = parse_der_node(cursor)?;
            cursor = rest;
        }
        if cursor.len() < 2 {
            return Err("unterminated BER indefinite length".to_string());
        }
        let content_len = (cursor.as_ptr() as usize) - start;
        return Ok((
            DerNode {
                tag,
                content: &input[2..2 + content_len],
            },
            &cursor[2..],
        ));
    }
    let (hdr_len, content_len) = if len_byte & 0x80 == 0 {
        (2usize, len_byte as usize)
    } else {
        let num_octets = (len_byte & 0x7f) as usize;
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            return Err("invalid DER length octets".to_string());
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | (b as usize);
        }
        (2 + num_octets, len)
    };
    let end = hdr_len
        .checked_add(content_len)
        .ok_or_else(|| "DER length overflow".to_string())?;
    if end > input.len() {
        return Err(format!(
            "DER node length {} exceeds remaining {} bytes",
            end,
            input.len()
        ));
    }
    Ok((
        DerNode {
            tag,
            content: &input[hdr_len..end],
        },
        &input[end..],
    ))
}

fn parse_der_children(mut content: &[u8]) -> Result<Vec<DerNode<'_>>, String> {
    let mut out = Vec::new();
    while !content.is_empty() {
        let (node, rest) = parse_der_node(content)?;
        out.push(node);
        content = rest;
    }
    Ok(out)
}

pub fn encode_der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(content);
    out
}

fn decode_oid(bytes: &[u8]) -> Result<String, String> {
    if bytes.is_empty() {
        return Err("empty OID".to_string());
    }
    let first = bytes[0];
    let mut arcs = vec![(first / 40) as u64, (first % 40) as u64];
    let mut acc = 0u64;
    let mut in_arc = false;
    for &b in &bytes[1..] {
        in_arc = true;
        acc = (acc << 7) | ((b & 0x7f) as u64);
        if b & 0x80 == 0 {
            arcs.push(acc);
            acc = 0;
            in_arc = false;
        }
    }
    if in_arc {
        return Err("truncated OID arc".to_string());
    }
    Ok(arcs
        .iter()
        .map(|a| a.to_string())
        .collect::<Vec<_>>()
        .join("."))
}

struct ParsedCms {
    digest_oid: String,
    digest_alg: Option<DigestAlg>,
    message_digest: Option<Vec<u8>>,
    signing_time: String,
    signed_attrs_inner: Option<Vec<u8>>,
    signature: Option<Vec<u8>>,
    certs: Vec<X509CertInfo>,
}

fn parse_cms_signed_data(raw: &[u8]) -> Result<ParsedCms, String> {
    let (ci, _) = parse_der_node(raw)?;
    if ci.tag != 0x30 {
        return Err("CMS ContentInfo is not a SEQUENCE".to_string());
    }
    let ci_children = parse_der_children(ci.content)?;
    if ci_children.len() < 2 || ci_children[0].tag != 0x06 {
        return Err("CMS ContentInfo missing contentType OID".to_string());
    }
    let ctype = decode_oid(ci_children[0].content)?;
    if ctype != "1.2.840.113549.1.7.2" {
        return Err(format!("unsupported CMS contentType OID {}", ctype));
    }
    // [0] EXPLICIT SignedData
    let sd_wrap = &ci_children[1];
    let (sd_seq, _) = parse_der_node(sd_wrap.content)?;
    if sd_seq.tag != 0x30 {
        return Err("SignedData is not a SEQUENCE".to_string());
    }
    let sd_fields = parse_der_children(sd_seq.content)?;

    let mut certs = Vec::new();
    let mut signer_infos_node: Option<&DerNode<'_>> = None;

    for f in &sd_fields {
        match f.tag {
            0xa0 => {
                // [0] IMPLICIT CertificateSet
                if let Ok(cert_nodes) = parse_der_children(f.content) {
                    for cn in cert_nodes {
                        if cn.tag == 0x30 {
                            if let Ok(info) = parse_x509_cert(cn.content) {
                                certs.push(info);
                            }
                        }
                    }
                }
            }
            0x31 => {
                // Last SET in SignedData is signerInfos (first SET is digestAlgorithms)
                signer_infos_node = Some(f);
            }
            _ => {}
        }
    }

    let si_set = signer_infos_node.ok_or_else(|| "SignedData missing signerInfos".to_string())?;
    let sis = parse_der_children(si_set.content)?;
    let first_si = sis
        .first()
        .ok_or_else(|| "SignedData has 0 SignerInfo entries".to_string())?;
    let si_fields = parse_der_children(first_si.content)?;
    if si_fields.len() < 5 {
        return Err("SignerInfo too short".to_string());
    }

    // SignerInfo ::= SEQUENCE { version, sid, digestAlgorithm, [0] signedAttrs OPTIONAL, signatureAlgorithm, signature, ... }
    let alg_children = parse_der_children(si_fields[2].content)?;
    let digest_oid = alg_children
        .first()
        .filter(|n| n.tag == 0x06)
        .map(|n| decode_oid(n.content))
        .transpose()?
        .unwrap_or_default();
    let digest_alg = DigestAlg::from_oid(&digest_oid);

    let mut idx = 3usize;
    let mut signed_attrs_inner = None;
    let mut message_digest = None;
    let mut signing_time = String::new();

    if idx < si_fields.len() && si_fields[idx].tag == 0xa0 {
        signed_attrs_inner = Some(si_fields[idx].content.to_vec());
        if let Ok(attrs) = parse_der_children(si_fields[idx].content) {
            for attr in attrs {
                if attr.tag != 0x30 {
                    continue;
                }
                if let Ok(parts) = parse_der_children(attr.content) {
                    if parts.len() >= 2 && parts[0].tag == 0x06 {
                        if let Ok(oid) = decode_oid(parts[0].content) {
                            if let Ok(vals) = parse_der_children(parts[1].content) {
                                if let Some(v0) = vals.first() {
                                    if oid == "1.2.840.113549.1.9.4" && v0.tag == 0x04 {
                                        message_digest = Some(v0.content.to_vec());
                                    } else if oid == "1.2.840.113549.1.9.5" {
                                        signing_time =
                                            String::from_utf8_lossy(v0.content).into_owned();
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        idx += 1;
    }

    // Skip signatureAlgorithm SEQUENCE
    if idx < si_fields.len() && si_fields[idx].tag == 0x30 {
        idx += 1;
    }
    let signature = if idx < si_fields.len() && si_fields[idx].tag == 0x04 {
        Some(si_fields[idx].content.to_vec())
    } else {
        None
    };

    Ok(ParsedCms {
        digest_oid,
        digest_alg,
        message_digest,
        signing_time,
        signed_attrs_inner,
        signature,
        certs,
    })
}

fn parse_x509_cert(cert_seq_content: &[u8]) -> Result<X509CertInfo, String> {
    let top = parse_der_children(cert_seq_content)?;
    let tbs = top.first().ok_or("X.509 missing tbsCertificate")?;
    if tbs.tag != 0x30 {
        return Err("tbsCertificate is not SEQUENCE".to_string());
    }
    let fields = parse_der_children(tbs.content)?;
    let mut i = 0usize;
    if fields.first().map(|n| n.tag == 0xa0).unwrap_or(false) {
        i += 1; // optional explicit [0] version
    }
    if fields.len() < i + 6 {
        return Err("tbsCertificate truncated".to_string());
    }
    let serial_hex = hex_encode(strip_leading_zero(fields[i].content));
    let issuer = parse_x509_name(fields[i + 2].content).0;
    let (not_before, not_after) = parse_x509_validity(fields[i + 3].content);
    let (subject, subject_cn) = parse_x509_name(fields[i + 4].content);
    let (key_algorithm, rsa_modulus, rsa_exponent) = parse_x509_spki(fields[i + 5].content);

    Ok(X509CertInfo {
        subject,
        subject_cn,
        issuer,
        serial_hex,
        not_before,
        not_after,
        key_algorithm,
        rsa_modulus,
        rsa_exponent,
    })
}

fn parse_x509_name(content: &[u8]) -> (String, String) {
    let mut parts = Vec::new();
    let mut cn = String::new();
    if let Ok(rdns) = parse_der_children(content) {
        for rdn in rdns {
            if let Ok(avas) = parse_der_children(rdn.content) {
                for ava in avas {
                    if let Ok(kv) = parse_der_children(ava.content) {
                        if kv.len() >= 2 && kv[0].tag == 0x06 {
                            let oid = decode_oid(kv[0].content).unwrap_or_default();
                            let val = String::from_utf8_lossy(kv[1].content).into_owned();
                            let label = match oid.as_str() {
                                "2.5.4.3" => {
                                    cn = val.clone();
                                    "CN"
                                }
                                "2.5.4.10" => "O",
                                "2.5.4.11" => "OU",
                                "2.5.4.6" => "C",
                                "1.2.840.113549.1.9.1" => "E",
                                _ => continue,
                            };
                            parts.push(format!("{}={}", label, val));
                        }
                    }
                }
            }
        }
    }
    (parts.join(", "), cn)
}

fn parse_x509_validity(content: &[u8]) -> (String, String) {
    if let Ok(times) = parse_der_children(content) {
        if times.len() >= 2 {
            return (
                String::from_utf8_lossy(times[0].content).into_owned(),
                String::from_utf8_lossy(times[1].content).into_owned(),
            );
        }
    }
    (String::new(), String::new())
}

fn parse_x509_spki(content: &[u8]) -> (String, Option<Vec<u8>>, Option<Vec<u8>>) {
    let Ok(parts) = parse_der_children(content) else {
        return ("unknown".to_string(), None, None);
    };
    if parts.len() < 2 {
        return ("unknown".to_string(), None, None);
    }
    let alg_oid = parse_der_children(parts[0].content)
        .ok()
        .and_then(|v| v.first().and_then(|n| decode_oid(n.content).ok()))
        .unwrap_or_default();
    let alg_name = match alg_oid.as_str() {
        "1.2.840.113549.1.1.1" => "RSA".to_string(),
        "1.2.840.10045.2.1" => "ECDSA".to_string(),
        "1.3.101.112" => "Ed25519".to_string(),
        other => other.to_string(),
    };

    if alg_name == "RSA" && parts[1].tag == 0x03 && parts[1].content.len() > 2 {
        // BIT STRING: first byte is unused bits (0x00), followed by RSAPublicKey SEQUENCE { n, e }
        let bit_payload = &parts[1].content[1..];
        if let Ok((rsa_seq, _)) = parse_der_node(bit_payload) {
            if rsa_seq.tag == 0x30 {
                if let Ok(nums) = parse_der_children(rsa_seq.content) {
                    if nums.len() >= 2 && nums[0].tag == 0x02 && nums[1].tag == 0x02 {
                        let n = strip_leading_zero(nums[0].content).to_vec();
                        let e = strip_leading_zero(nums[1].content).to_vec();
                        return (format!("RSA-{}", n.len() * 8), Some(n), Some(e));
                    }
                }
            }
        }
    }
    (alg_name, None, None)
}

fn strip_leading_zero(b: &[u8]) -> &[u8] {
    let mut i = 0;
    while i + 1 < b.len() && b[i] == 0 {
        i += 1;
    }
    &b[i..]
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

// ============================================================================
// Pure-Rust Big-Uint Modular Exponentiation + RSA PKCS#1 v1.5 Verification
// ============================================================================

/// Compute `base^exp mod modulus` over big-endian unsigned byte slices.
pub fn mod_pow_be(base: &[u8], exp: &[u8], modulus: &[u8]) -> Vec<u8> {
    let m = BigUint::from_be_bytes(modulus);
    if m.is_zero() {
        return Vec::new();
    }
    let b = BigUint::from_be_bytes(base).rem(&m);
    let e = BigUint::from_be_bytes(exp);
    let res = b.mod_pow(&e, &m);
    res.to_be_bytes_padded(modulus.len())
}

pub fn verify_rsa_pkcs1v15(
    sig: &[u8],
    e: &[u8],
    n: &[u8],
    alg: DigestAlg,
    expected_hash: &[u8],
) -> bool {
    let k = n.len();
    if k < 48 || sig.is_empty() || sig.len() > k {
        return false;
    }
    let em = mod_pow_be(sig, e, n);
    if em.len() != k || em[0] != 0x00 || em[1] != 0x01 {
        return false;
    }
    let prefix = alg.digest_info_prefix();
    let t_len = prefix.len() + expected_hash.len();
    if k < t_len + 11 {
        return false;
    }
    let ps_end = k - t_len - 1;
    if !em[2..ps_end].iter().all(|&b| b == 0xff) {
        return false;
    }
    if em[ps_end] != 0x00 {
        return false;
    }
    let mut expected_t = Vec::with_capacity(t_len);
    expected_t.extend_from_slice(prefix);
    expected_t.extend_from_slice(expected_hash);
    ct_eq(&em[ps_end + 1..], &expected_t)
}

#[derive(Clone)]
struct BigUint {
    // Little-endian base-2^32 limbs
    limbs: Vec<u32>,
}

impl BigUint {
    fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    fn one() -> Self {
        Self { limbs: vec![1] }
    }

    fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    fn trim(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    fn from_be_bytes(bytes: &[u8]) -> Self {
        let mut limbs = Vec::with_capacity(bytes.len().div_ceil(4));
        let mut i = bytes.len();
        while i > 0 {
            let start = i.saturating_sub(4);
            let mut val = 0u32;
            for &b in &bytes[start..i] {
                val = (val << 8) | (b as u32);
            }
            limbs.push(val);
            i = start;
        }
        let mut s = Self { limbs };
        s.trim();
        s
    }

    fn to_be_bytes_padded(&self, width: usize) -> Vec<u8> {
        let mut out = vec![0u8; width];
        for (idx, &limb) in self.limbs.iter().enumerate() {
            let bytes = limb.to_be_bytes();
            for (j, &b) in bytes.iter().enumerate() {
                let pos = idx * 4 + (3 - j);
                if pos < width {
                    out[width - 1 - pos] = b;
                }
            }
        }
        out
    }

    fn bit_len(&self) -> usize {
        match self.limbs.last() {
            None => 0,
            Some(&top) => (self.limbs.len() - 1) * 32 + (32 - top.leading_zeros() as usize),
        }
    }

    fn get_bit(&self, bit: usize) -> bool {
        let limb = bit / 32;
        let off = bit % 32;
        if limb >= self.limbs.len() {
            false
        } else {
            ((self.limbs[limb] >> off) & 1) != 0
        }
    }

    fn cmp_val(&self, other: &Self) -> std::cmp::Ordering {
        if self.limbs.len() != other.limbs.len() {
            return self.limbs.len().cmp(&other.limbs.len());
        }
        for (&a, &b) in self.limbs.iter().rev().zip(other.limbs.iter().rev()) {
            if a != b {
                return a.cmp(&b);
            }
        }
        std::cmp::Ordering::Equal
    }

    fn sub_assign(&mut self, other: &Self) {
        let mut borrow = 0i64;
        for i in 0..self.limbs.len() {
            let a = self.limbs[i] as i64;
            let b = other.limbs.get(i).copied().unwrap_or(0) as i64;
            let mut d = a - b - borrow;
            if d < 0 {
                d += 1i64 << 32;
                borrow = 1;
            } else {
                borrow = 0;
            }
            self.limbs[i] = d as u32;
        }
        self.trim();
    }

    fn shl1_add_bit(&mut self, bit: bool) {
        let mut carry = u32::from(bit);
        for limb in &mut self.limbs {
            let next_carry = *limb >> 31;
            *limb = (*limb << 1) | carry;
            carry = next_carry;
        }
        if carry != 0 {
            self.limbs.push(carry);
        }
    }

    fn mul(&self, other: &Self) -> Self {
        if self.is_zero() || other.is_zero() {
            return Self::zero();
        }
        let mut out = vec![0u32; self.limbs.len() + other.limbs.len()];
        for (i, &a) in self.limbs.iter().enumerate() {
            let mut carry = 0u64;
            for (j, &b) in other.limbs.iter().enumerate() {
                let prod = (a as u64) * (b as u64) + (out[i + j] as u64) + carry;
                out[i + j] = prod as u32;
                carry = prod >> 32;
            }
            out[i + other.limbs.len()] = carry as u32;
        }
        let mut r = Self { limbs: out };
        r.trim();
        r
    }

    fn rem(&self, m: &Self) -> Self {
        if self.cmp_val(m) == std::cmp::Ordering::Less {
            return self.clone();
        }
        let mut r = Self::zero();
        for bit in (0..self.bit_len()).rev() {
            r.shl1_add_bit(self.get_bit(bit));
            if r.cmp_val(m) != std::cmp::Ordering::Less {
                r.sub_assign(m);
            }
        }
        r
    }

    fn mod_pow(&self, exp: &Self, m: &Self) -> Self {
        let mut result = Self::one().rem(m);
        let mut base = self.rem(m);
        let bits = exp.bit_len();
        for bit in 0..bits {
            if exp.get_bit(bit) {
                result = result.mul(&base).rem(m);
            }
            if bit + 1 < bits {
                base = base.mul(&base).rem(m);
            }
        }
        result
    }
}

// ============================================================================
// Clean-Room FIPS 180-4 SHA-256, SHA-384, and SHA-512
// ============================================================================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in msg.chunks_exact(64) {
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

fn sha512_core(data: &[u8], mut h: [u64; 8]) -> [u64; 8] {
    let bit_len = (data.len() as u128).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 128) != 112 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u64; 80];
    for chunk in msg.chunks_exact(128) {
        for (i, word) in chunk.chunks_exact(8).enumerate() {
            w[i] = u64::from_be_bytes([
                word[0], word[1], word[2], word[3], word[4], word[5], word[6], word[7],
            ]);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA512_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    h
}

pub fn sha512(data: &[u8]) -> [u8; 64] {
    let h = sha512_core(
        data,
        [
            0x6a09e667f3bcc908,
            0xbb67ae8584caa73b,
            0x3c6ef372fe94f82b,
            0xa54ff53a5f1d36f1,
            0x510e527fade682d1,
            0x9b05688c2b3e6c1f,
            0x1f83d9abfb41bd6b,
            0x5be0cd19137e2179,
        ],
    );
    let mut out = [0u8; 64];
    for (i, word) in h.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn sha384(data: &[u8]) -> [u8; 48] {
    let h = sha512_core(
        data,
        [
            0xcbbb9d5dc1059ed8,
            0x629a292a367cd507,
            0x9159015a3070dd17,
            0x152fecd8f70e5939,
            0x67332667ffc00b31,
            0x8eb44a8768581511,
            0xdb0c2e0d64f98fa7,
            0x47b5481dbefa4fa4,
        ],
    );
    let mut out = [0u8; 48];
    for (i, word) in h.iter().take(6).enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&word.to_be_bytes());
    }
    out
}
