//! Deterministic PDF AcroForm field inspection, filling, appearance generation, and flattening.

use std::collections::BTreeMap;

use crate::content::{extract_pages, parse_rect, Rect};
use crate::pdf::{decode_stream_bytes, resolve_in, write_clean_pdf, PdfDocument, PdfError, PdfVal};
use crate::xray::json_escape;

#[derive(Debug, Clone)]
pub struct FormField {
    pub obj_id: u32,
    pub name: String,
    pub field_type: String, // Tx, Btn, Ch, Sig
    pub value: String,
    pub default_value: String,
    pub options: Vec<String>,
    pub required: bool,
    pub page: usize,
    pub rect: Option<Rect>,
}

pub fn inspect_forms(doc: &PdfDocument) -> Vec<FormField> {
    let mut fields = Vec::new();
    let Some(root_id) = doc.root_id() else {
        return fields;
    };
    let Some(cat) = doc.objects.get(&root_id).and_then(|v| v.as_dict()) else {
        return fields;
    };
    let Some(acro) = cat
        .get("AcroForm")
        .and_then(|v| resolve_in(&doc.objects, v))
        .and_then(|v| v.as_dict())
    else {
        return fields;
    };
    let Some(arr) = acro
        .get("Fields")
        .and_then(|v| resolve_in(&doc.objects, v))
        .and_then(|v| v.as_array())
    else {
        return fields;
    };

    let pages = extract_pages(&doc.objects, &doc.trailer);
    let page_by_obj: BTreeMap<u32, usize> = pages.iter().map(|p| (p.obj_id, p.number)).collect();

    for item in arr {
        if let Some((fid, _)) = item.as_ref() {
            collect_field(doc, fid, "", "", &page_by_obj, &mut fields, 0);
        }
    }
    fields
}

fn collect_field(
    doc: &PdfDocument,
    fid: u32,
    parent_name: &str,
    parent_ft: &str,
    page_by_obj: &BTreeMap<u32, usize>,
    out: &mut Vec<FormField>,
    depth: usize,
) {
    if depth > 16 {
        return;
    }
    let Some(dict) = doc.objects.get(&fid).and_then(|v| v.as_dict()) else {
        return;
    };
    let local_name = dict
        .get("T")
        .and_then(|v| resolve_in(&doc.objects, v))
        .and_then(|v| v.as_text())
        .unwrap_or_default();
    let full_name = if parent_name.is_empty() {
        local_name
    } else if local_name.is_empty() {
        parent_name.to_string()
    } else {
        format!("{}.{}", parent_name, local_name)
    };
    let ft = dict
        .get("FT")
        .and_then(|v| v.as_name())
        .unwrap_or(parent_ft);

    if let Some(kids) = dict
        .get("Kids")
        .and_then(|v| resolve_in(&doc.objects, v))
        .and_then(|v| v.as_array())
    {
        if !kids.is_empty() {
            let mut had_named_kids = false;
            for k in kids {
                if let Some((kid_id, _)) = k.as_ref() {
                    if doc
                        .objects
                        .get(&kid_id)
                        .and_then(|v| v.as_dict())
                        .is_some_and(|d| d.contains_key("T"))
                    {
                        had_named_kids = true;
                        collect_field(doc, kid_id, &full_name, ft, page_by_obj, out, depth + 1);
                    }
                }
            }
            if had_named_kids {
                return;
            }
        }
    }

    if full_name.is_empty() {
        return;
    }
    let value = dict
        .get("V")
        .and_then(|v| resolve_in(&doc.objects, v))
        .and_then(|v| v.as_text())
        .unwrap_or_default();
    let default_value = dict
        .get("DV")
        .and_then(|v| resolve_in(&doc.objects, v))
        .and_then(|v| v.as_text())
        .unwrap_or_default();
    let mut options = Vec::new();
    if let Some(opt_arr) = dict
        .get("Opt")
        .and_then(|v| resolve_in(&doc.objects, v))
        .and_then(|v| v.as_array())
    {
        for o in opt_arr {
            if let Some(t) = o.as_text() {
                options.push(t);
            }
        }
    }
    let ff = dict.get("Ff").and_then(|v| v.as_i64()).unwrap_or(0);
    let required = (ff & 2) != 0;
    let page = dict
        .get("P")
        .and_then(|v| v.as_ref())
        .and_then(|(pid, _)| page_by_obj.get(&pid).copied())
        .unwrap_or(1);
    let rect = dict
        .get("Rect")
        .and_then(|v| resolve_in(&doc.objects, v))
        .and_then(parse_rect);

    out.push(FormField {
        obj_id: fid,
        name: full_name,
        field_type: if ft.is_empty() {
            "Tx".to_string()
        } else {
            ft.to_string()
        },
        value,
        default_value,
        options,
        required,
        page,
        rect,
    });
}

pub fn fill_forms(
    doc: &PdfDocument,
    values: &BTreeMap<String, String>,
    flatten: bool,
) -> Result<(Vec<u8>, usize), PdfError> {
    let root_id = doc
        .root_id()
        .ok_or_else(|| PdfError("cannot locate PDF /Root catalog".to_string()))?;
    let fields = inspect_forms(doc);
    let mut objects = doc.objects.clone();
    let mut next_id = doc.next_free_id();
    let mut filled = 0usize;

    // Create a clean standard Helvetica Type1 font object for appearance streams / flattening
    let font_id = next_id;
    next_id += 1;
    let mut font_dict = BTreeMap::new();
    font_dict.insert("Type".to_string(), PdfVal::Name("Font".to_string()));
    font_dict.insert("Subtype".to_string(), PdfVal::Name("Type1".to_string()));
    font_dict.insert(
        "BaseFont".to_string(),
        PdfVal::Name("Helvetica".to_string()),
    );
    objects.insert(font_id, PdfVal::Dict(font_dict));

    let pages = extract_pages(&doc.objects, &doc.trailer);
    let mut flatten_ops_by_page: BTreeMap<usize, Vec<String>> = BTreeMap::new();

    for field in &fields {
        let Some(new_val) = values.get(&field.name) else {
            continue;
        };
        filled += 1;

        if let Some(fdict) = objects.get_mut(&field.obj_id).and_then(|v| v.as_dict_mut()) {
            if field.field_type == "Btn" {
                let checked = matches!(
                    new_val.to_ascii_lowercase().as_str(),
                    "true" | "yes" | "on" | "1" | "checked"
                );
                let state = if checked { "Yes" } else { "Off" };
                fdict.insert("V".to_string(), PdfVal::Name(state.to_string()));
                fdict.insert("AS".to_string(), PdfVal::Name(state.to_string()));
            } else {
                fdict.insert("V".to_string(), PdfVal::Str(new_val.as_bytes().to_vec()));
            }

            if let Some(rect) = &field.rect {
                let w = (rect.x1 - rect.x0).max(20.0);
                let h = (rect.y1 - rect.y0).max(12.0);
                let display = if field.field_type == "Btn" {
                    if matches!(
                        new_val.to_ascii_lowercase().as_str(),
                        "true" | "yes" | "on" | "1" | "checked"
                    ) {
                        "X".to_string()
                    } else {
                        String::new()
                    }
                } else {
                    new_val.clone()
                };

                // Generate deterministic /AP << /N ... >> appearance stream
                let ap_id = next_id;
                next_id += 1;
                let escaped = escape_pdf_literal(&display);
                let ap_stream = format!(
                    "q 0 0 0 rg BT /Helv 10 Tf 2 {:.2} Td ({}) Tj ET Q\n",
                    (h * 0.25).max(2.0),
                    escaped
                );
                let mut font_res = BTreeMap::new();
                font_res.insert("Helv".to_string(), PdfVal::Ref(font_id, 0));
                let mut res = BTreeMap::new();
                res.insert("Font".to_string(), PdfVal::Dict(font_res));
                let mut ap_dict = BTreeMap::new();
                ap_dict.insert("Type".to_string(), PdfVal::Name("XObject".to_string()));
                ap_dict.insert("Subtype".to_string(), PdfVal::Name("Form".to_string()));
                ap_dict.insert(
                    "BBox".to_string(),
                    PdfVal::Array(vec![
                        PdfVal::Real(0.0),
                        PdfVal::Real(0.0),
                        PdfVal::Real(w),
                        PdfVal::Real(h),
                    ]),
                );
                ap_dict.insert("Resources".to_string(), PdfVal::Dict(res));
                ap_dict.insert("Length".to_string(), PdfVal::Int(ap_stream.len() as i64));
                objects.insert(
                    ap_id,
                    PdfVal::Stream {
                        dict: ap_dict,
                        data: ap_stream.into_bytes(),
                    },
                );

                let mut ap_map = BTreeMap::new();
                ap_map.insert("N".to_string(), PdfVal::Ref(ap_id, 0));
                if let Some(fd) = objects.get_mut(&field.obj_id).and_then(|v| v.as_dict_mut()) {
                    fd.insert("AP".to_string(), PdfVal::Dict(ap_map));
                }

                if flatten && !display.is_empty() {
                    flatten_ops_by_page
                        .entry(field.page)
                        .or_default()
                        .push(format!(
                            "q 0 0 0 rg BT /Helv 10 Tf {:.2} {:.2} Td ({}) Tj ET Q\n",
                            rect.x0 + 2.0,
                            rect.y0 + (h * 0.25).max(2.0),
                            escaped
                        ));
                }
            }
        }
    }

    if flatten {
        // Bake filled field appearances directly into page streams and remove /AcroForm
        for (page_num, extra_ops) in flatten_ops_by_page {
            if let Some(pinfo) = pages.iter().find(|p| p.number == page_num) {
                if let Some(&cid) = pinfo.content_ids.last() {
                    if let Some(PdfVal::Stream { dict, data }) = objects.get(&cid).cloned() {
                        let mut raw = decode_stream_bytes(&dict, &data).unwrap_or_default();
                        raw.push(b'\n');
                        for line in extra_ops {
                            raw.extend_from_slice(line.as_bytes());
                        }
                        let mut new_dict = dict;
                        new_dict.remove("Filter");
                        new_dict.remove("DecodeParms");
                        new_dict.insert("Length".to_string(), PdfVal::Int(raw.len() as i64));
                        objects.insert(
                            cid,
                            PdfVal::Stream {
                                dict: new_dict,
                                data: raw,
                            },
                        );
                    }
                }
                // Ensure page /Resources /Font has /Helv and remove widget /Annots
                if let Some(pdict) = objects.get_mut(&pinfo.obj_id).and_then(|v| v.as_dict_mut()) {
                    pdict.remove("Annots");
                    let res = pdict
                        .entry("Resources".to_string())
                        .or_insert_with(|| PdfVal::Dict(BTreeMap::new()));
                    if let Some(rdict) = res.as_dict_mut() {
                        let fonts = rdict
                            .entry("Font".to_string())
                            .or_insert_with(|| PdfVal::Dict(BTreeMap::new()));
                        if let Some(fmap) = fonts.as_dict_mut() {
                            fmap.insert("Helv".to_string(), PdfVal::Ref(font_id, 0));
                        }
                    }
                }
            }
        }
        if let Some(cat) = objects.get_mut(&root_id).and_then(|v| v.as_dict_mut()) {
            cat.remove("AcroForm");
        }
    } else if let Some(cat) = objects.get(&root_id).and_then(|v| v.as_dict()).cloned() {
        if let Some((acro_id, _)) = cat.get("AcroForm").and_then(|v| v.as_ref()) {
            if let Some(adict) = objects.get_mut(&acro_id).and_then(|v| v.as_dict_mut()) {
                adict.insert("NeedAppearances".to_string(), PdfVal::Bool(true));
            }
        }
    }

    let info_id = doc
        .trailer
        .get("Info")
        .and_then(|v| v.as_ref())
        .map(|(id, _)| id);
    let out = write_clean_pdf(&objects, root_id, info_id, true);
    Ok((out, filled))
}

fn escape_pdf_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            '\\' => out.push_str("\\\\"),
            '\n' | '\r' => out.push(' '),
            other => out.push(other),
        }
    }
    out
}

pub fn format_forms_text(path: &str, fields: &[FormField]) -> String {
    let mut out = format!("pdfsurgeon forms :: {} ({} field(s))\n", path, fields.len());
    for f in fields {
        let req = if f.required { " [required]" } else { "" };
        out.push_str(&format!(
            "  - {} ({}) page={} value=\"{}\"{}\n",
            f.name, f.field_type, f.page, f.value, req
        ));
    }
    out
}

pub fn format_forms_json(path: &str, fields: &[FormField]) -> String {
    let mut items = Vec::new();
    for f in fields {
        let rect_json = if let Some(r) = &f.rect {
            format!("[{:.1},{:.1},{:.1},{:.1}]", r.x0, r.y0, r.x1, r.y1)
        } else {
            "null".to_string()
        };
        items.push(format!(
            "{{\"name\":\"{}\",\"type\":\"{}\",\"page\":{},\"value\":\"{}\",\"default\":\"{}\",\"required\":{},\"rect\":{}}}",
            json_escape(&f.name),
            json_escape(&f.field_type),
            f.page,
            json_escape(&f.value),
            json_escape(&f.default_value),
            f.required,
            rect_json
        ));
    }
    format!(
        "{{\"file\":\"{}\",\"field_count\":{},\"fields\":[{}]}}\n",
        json_escape(path),
        fields.len(),
        items.join(",")
    )
}
