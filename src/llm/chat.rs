//! The Chat Completions wire format, including the ways providers bend it.

use super::*;

pub fn body(model: &str, req: &Request, origin: &str, stream_options: bool, sees: bool) -> Value {
    let mut msgs = vec![json!({"role": "system", "content": req.system})];
    for (i, m) in req.msgs.iter().enumerate() {
        msgs.push(match m {
            Msg::User { text } => json!({"role": "user", "content": content(text, sees)}),
            Msg::Tool { id, content, .. } => json!({"role": "tool", "tool_call_id": id, "content": content}),
            Msg::Assistant(a) => {
                let same = a.origin == origin;
                let mut o = json!({"role": "assistant", "content": a.text});
                if !a.calls.is_empty() {
                    if a.text.is_empty() {
                        o["content"] = Value::Null;
                    }
                    let calls = a.calls.iter().map(|c| {
                        // Strict servers reject a history with malformed arguments.
                        let valid = serde_json::from_str::<Value>(&c.args).is_ok_and(|v| v.is_object());
                        let mut t = json!({
                            "id": c.id, "type": "function",
                            "function": {"name": c.name, "arguments": if valid { c.args.as_str() } else { "{}" }}
                        });
                        if let (true, Some(Value::Object(x))) = (same, &c.extra) {
                            for (k, v) in x {
                                t[k] = v.clone();
                            }
                        }
                        t
                    });
                    o["tool_calls"] = calls.collect();
                }
                if same && let Value::Object(x) = &a.replay {
                    for (k, v) in x {
                        o[k] = v.clone();
                    }
                }
                o
            }
        });
        if let Some(s) = screenshots(req.msgs, i) {
            msgs.push(json!({"role": "user", "content": content(&s, sees)}));
        }
    }
    let mut b = json!({"model": model, "messages": msgs, "stream": true});
    if stream_options {
        b["stream_options"] = json!({"include_usage": true});
    }
    if !req.tools.is_empty() {
        b["tools"] = req
            .tools
            .iter()
            .map(|t| json!({"type": "function", "function": {"name": t.name, "description": t.description, "parameters": t.parameters}}))
            .collect();
    }
    b
}

/// Plain text stays a string, because not every server takes a list.
fn content(text: &str, sees: bool) -> Value {
    if !sees {
        return json!(picture::left_out(text));
    }
    let Some(parts) = picture::parts(text) else { return json!(text) };
    let part = |p: &picture::Part| match p {
        picture::Part::Text(t) => json!({"type": "text", "text": t}),
        picture::Part::Image(url) => json!({"type": "image_url", "image_url": {"url": url}}),
    };
    parts.iter().map(part).collect()
}

#[derive(Default)]
struct Partial {
    index: Option<u64>,
    call: Call,
}

#[derive(Default)]
pub struct Acc {
    text: String,
    reasoning: String,
    /// The field name the provider used, which it wants back unchanged.
    reasoning_field: Option<&'static str>,
    details: Vec<Value>,
    calls: Vec<Partial>,
    usage: Option<Usage>,
    finish: Option<String>,
    think: Think,
    /// Content held back because it may be the start of a tag.
    pending: String,
}

/// Inline `<think>…</think>` at the start of the content.
#[derive(Default)]
enum Think {
    #[default]
    Unknown,
    Inside,
    /// Skipping the blank lines that follow the closing tag.
    After,
    No,
}

const OPEN: &str = "<think>";
const CLOSE: &str = "</think>";

/// Length of the longest suffix of `s` that could be the start of `tag`.
fn held(s: &str, tag: &str) -> usize {
    (1..tag.len()).rev().find(|n| s.ends_with(&tag[..*n])).unwrap_or(0)
}

impl Acc {
    fn content(&mut self, pending: &mut String, last: bool, out: &mut Vec<Delta>) {
        loop {
            match self.think {
                Think::Unknown => {
                    let t = pending.trim_start();
                    if let Some(rest) = t.strip_prefix(OPEN) {
                        *pending = rest.to_string();
                        self.think = Think::Inside;
                    } else if !last && OPEN.starts_with(t) {
                        return; // still undecided, including empty
                    } else {
                        self.think = Think::No;
                    }
                }
                Think::Inside => {
                    if let Some(i) = pending.find(CLOSE) {
                        let rest = pending.split_off(i)[CLOSE.len()..].to_string();
                        self.emit_reasoning(std::mem::replace(pending, rest), out);
                        self.think = Think::After;
                    } else {
                        let keep = if last { 0 } else { held(pending, CLOSE) };
                        let rest = pending.split_off(pending.len() - keep);
                        self.emit_reasoning(std::mem::replace(pending, rest), out);
                        return;
                    }
                }
                Think::After => {
                    *pending = pending.trim_start().to_string();
                    if pending.is_empty() {
                        return;
                    }
                    self.think = Think::No;
                }
                Think::No => {
                    if !pending.is_empty() {
                        self.text.push_str(pending);
                        out.push(Delta::Text(std::mem::take(pending)));
                    }
                    return;
                }
            }
        }
    }

    fn emit_reasoning(&mut self, s: String, out: &mut Vec<Delta>) {
        if !s.is_empty() {
            self.reasoning.push_str(&s);
            out.push(Delta::Reasoning(s));
        }
    }

    fn tool_delta(&mut self, t: &Value, out: &mut Vec<Delta>) {
        let id = t["id"].as_str().filter(|s| !s.is_empty());
        let index = t["index"].as_u64();
        let f = &t["function"];
        let name = f["name"].as_str().filter(|s| !s.is_empty());
        // Match on index, but a new id on a known index is a new call.
        let known = match (index, id) {
            (Some(i), Some(id)) => {
                self.calls.iter().rposition(|c| c.index == Some(i) && (c.call.id == id || c.call.id.is_empty()))
            }
            (Some(i), None) => self.calls.iter().rposition(|c| c.index == Some(i)),
            (None, Some(id)) => self.calls.iter().rposition(|c| c.call.id == id),
            (None, None) if name.is_none() => self.calls.len().checked_sub(1),
            (None, None) => None,
        };
        let i = known.unwrap_or_else(|| {
            self.calls.push(Partial { index, ..Default::default() });
            self.calls.len() - 1
        });
        let c = &mut self.calls[i].call;
        if let Some(id) = id {
            c.id = id.into();
        }
        if let Some(n) = name {
            // Some servers repeat the full name in every chunk.
            if c.name.is_empty() {
                c.name = n.into();
            }
        }
        match &f["arguments"] {
            Value::String(s) => c.args.push_str(s),
            Value::Object(o) => c.args = serde_json::to_string(o).unwrap_or_default(),
            _ => {}
        }
        if let Some(x) = t.get("extra_content") {
            c.extra = Some(json!({"extra_content": x}));
        }
        out.push(Delta::CallProgress { name: c.name.clone(), bytes: c.args.len() });
    }

    /// OpenRouter streams structured reasoning in pieces that belong together.
    fn detail(&mut self, d: &Value) {
        if let Some(last) = self.details.last_mut()
            && last["type"] == d["type"]
            && last["index"] == d["index"]
            && d["type"] != "reasoning.encrypted"
        {
            for k in ["text", "summary"] {
                if let Some(s) = d[k].as_str() {
                    last[k] = json!(format!("{}{s}", last[k].as_str().unwrap_or("")));
                }
            }
            if !d["signature"].is_null() {
                last["signature"] = d["signature"].clone();
            }
            return;
        }
        self.details.push(d.clone());
    }
}

impl Accumulate for Acc {
    fn push(&mut self, v: &Value, out: &mut Vec<Delta>) -> Result<(), String> {
        if let Some(e) = v.get("error").filter(|e| !e.is_null()) {
            let m = e["message"].as_str().or(e.as_str()).map_or_else(|| e.to_string(), String::from);
            return Err(m);
        }
        let u = if v["usage"].is_object() { &v["usage"] } else { &v["x_groq"]["usage"] };
        if u.is_object() {
            self.usage = Some(Usage {
                input: u["prompt_tokens"].as_u64().unwrap_or(0),
                cached: u["prompt_tokens_details"]["cached_tokens"]
                    .as_u64()
                    .or(u["prompt_cache_hit_tokens"].as_u64())
                    .unwrap_or(0),
                output: u["completion_tokens"].as_u64().unwrap_or(0),
                cost: u["cost"].as_f64().unwrap_or(0.0),
            });
        }
        let Some(c) = v["choices"].get(0) else { return Ok(()) };
        // `message` instead of `delta` when the server did not stream.
        let d = if c["delta"].is_object() { &c["delta"] } else { &c["message"] };
        for f in ["reasoning_content", "reasoning"] {
            if let Some(s) = d[f].as_str().filter(|s| !s.is_empty()) {
                self.reasoning_field = Some(f);
                self.emit_reasoning(s.into(), out);
                break;
            }
        }
        for x in d["reasoning_details"].as_array().into_iter().flatten() {
            self.detail(x);
        }
        if let Some(s) = d["content"].as_str().filter(|s| !s.is_empty()) {
            let mut p = std::mem::take(&mut self.pending);
            p.push_str(s);
            self.content(&mut p, false, out);
            self.pending = p;
        }
        for t in d["tool_calls"].as_array().into_iter().flatten() {
            self.tool_delta(t, out);
        }
        if let Some(f) = c["finish_reason"].as_str() {
            self.finish = Some(f.into());
            let mut p = std::mem::take(&mut self.pending);
            self.content(&mut p, true, out);
        }
        Ok(())
    }

    fn finished(&self) -> bool {
        self.finish.is_some() || !self.text.is_empty() || !self.calls.is_empty()
    }

    fn finish(mut self: Box<Self>) -> Reply {
        let mut p = std::mem::take(&mut self.pending);
        self.content(&mut p, true, &mut Vec::new());
        let mut replay = serde_json::Map::new();
        if !self.details.is_empty() {
            replay.insert("reasoning_details".into(), json!(self.details));
        } else if let Some(f) = self.reasoning_field {
            replay.insert(f.into(), json!(self.reasoning));
        }
        let mut calls: Vec<Call> = self.calls.into_iter().map(|p| p.call).filter(|c| !c.name.is_empty()).collect();
        let mut ids = std::collections::HashSet::new();
        for (i, c) in calls.iter_mut().enumerate() {
            if c.id.is_empty() || !ids.insert(c.id.clone()) {
                c.id = format!("call_{i}_{:08x}", fresh());
                ids.insert(c.id.clone());
            }
            if c.args.trim().is_empty() {
                c.args = "{}".into();
            }
        }
        Reply {
            stop: match self.finish.as_deref() {
                Some("length") => Stop::Length,
                Some("content_filter") => Stop::Filtered,
                _ => Stop::Done,
            },
            usage: self.usage,
            served_by: None,
            msg: Assistant {
                text: self.text,
                reasoning: self.reasoning,
                calls,
                origin: String::new(),
                replay: if replay.is_empty() { Value::Null } else { Value::Object(replay) },
            },
        }
    }
}

pub(crate) fn fresh() -> u32 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new().build_hasher().finish() as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(events: &[Value]) -> (Reply, Vec<Delta>) {
        let mut a = Box::new(Acc::default());
        let mut out = vec![];
        for e in events {
            a.push(e, &mut out).unwrap();
        }
        (a.finish(), out)
    }
    fn delta(d: Value) -> Value {
        json!({"choices": [{"delta": d}]})
    }

    #[test]
    fn think_tags_split_anywhere() {
        let full = "<think>a < b</think>\n\nanswer <think> stays";
        for n in 1..full.len() {
            let ev: Vec<Value> =
                full.as_bytes().chunks(n).map(|c| delta(json!({"content": std::str::from_utf8(c).unwrap()}))).collect();
            let (r, _) = run(&ev);
            assert_eq!(r.msg.reasoning, "a < b", "chunk {n}");
            assert_eq!(r.msg.text, "answer <think> stays", "chunk {n}");
        }
    }

    #[test]
    fn openai_parallel_calls() {
        let (r, _) = run(&[
            delta(json!({"tool_calls": [{"index": 0, "id": "a", "function": {"name": "x", "arguments": ""}}]})),
            delta(json!({"tool_calls": [{"index": 0, "function": {"arguments": "{\"k\""}}]})),
            delta(json!({"tool_calls": [{"index": 1, "id": "b", "function": {"name": "y", "arguments": "{}"}}]})),
            delta(json!({"tool_calls": [{"index": 0, "function": {"arguments": ":1}"}}]})),
        ]);
        assert_eq!(r.msg.calls.len(), 2);
        assert_eq!(r.msg.calls[0].args, "{\"k\":1}");
        assert_eq!(r.msg.calls[1].name, "y");
    }

    #[test]
    fn sloppy_calls() {
        // Every call on index 0, object arguments, missing and duplicate ids.
        let (r, _) = run(&[
            delta(json!({"tool_calls": [{"index": 0, "id": "a", "function": {"name": "x", "arguments": {"k": 1}}}]})),
            delta(json!({"tool_calls": [{"index": 0, "id": "b", "function": {"name": "y"}}]})),
            delta(
                json!({"tool_calls": [{"function": {"name": "z", "arguments": "{}"}, "extra_content": {"google": {"thought_signature": "s"}}}]}),
            ),
        ]);
        let c = &r.msg.calls;
        assert_eq!(c.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(), ["x", "y", "z"]);
        assert_eq!((c[0].args.as_str(), c[1].args.as_str()), ("{\"k\":1}", "{}"));
        assert!(!c[2].id.is_empty() && c[2].extra.is_some());
    }

    #[test]
    fn replay_only_to_the_same_model() {
        let (mut r, _) = run(&[delta(json!({"reasoning_content": "hm", "content": "ok"}))]);
        r.msg.origin = "here".into();
        let msgs = [Msg::Assistant(r.msg)];
        let req = Request { system: "s", msgs: &msgs, tools: &[] };
        assert_eq!(body("m", &req, "here", true, true)["messages"][1]["reasoning_content"], "hm");
        assert!(body("m", &req, "elsewhere", true, true)["messages"][1].get("reasoning_content").is_none());
    }

    #[test]
    fn whole_message_and_errors() {
        let (r, _) = run(&[
            json!({"choices": [{"message": {"content": "hi"}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 3, "completion_tokens": 1}}),
        ]);
        assert_eq!(r.msg.text, "hi");
        assert_eq!(r.usage.unwrap().input, 3);
        assert!(Acc::default().push(&json!({"error": {"message": "boom"}}), &mut vec![]).is_err());
    }
}
