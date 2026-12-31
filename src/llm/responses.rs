//! The Responses wire format, used statelessly (`store: false`).

use super::*;

pub fn body(model: &str, req: &Request, origin: &str, sees: bool) -> Value {
    let mut input = Vec::new();
    for (i, m) in req.msgs.iter().enumerate() {
        match m {
            Msg::User { text } => input.push(json!({"role": "user", "content": content(text, sees)})),
            Msg::Tool { id, content, .. } => {
                input.push(json!({"type": "function_call_output", "call_id": id, "output": content}));
                if let Some(s) = screenshots(req.msgs, i) {
                    input.push(json!({"role": "user", "content": self::content(&s, sees)}));
                }
            }
            Msg::Assistant(a) => {
                if let (true, Value::Array(items)) = (a.origin == origin, &a.replay) {
                    input.extend(items.iter().cloned());
                    continue;
                }
                if !a.text.is_empty() {
                    input.push(json!({"role": "assistant", "content": a.text}));
                }
                for c in &a.calls {
                    input.push(json!({"type": "function_call", "call_id": c.id, "name": c.name, "arguments": c.args}));
                }
            }
        }
    }
    let mut b = json!({
        "model": model, "instructions": req.system, "input": input, "stream": true,
        "store": false, "include": ["reasoning.encrypted_content"]
    });
    if !req.tools.is_empty() {
        b["tools"] = req
            .tools
            .iter()
            .map(|t| json!({"type": "function", "name": t.name, "description": t.description, "parameters": t.parameters, "strict": false}))
            .collect();
    }
    b
}

fn content(text: &str, sees: bool) -> Value {
    if !sees {
        return json!(picture::left_out(text));
    }
    let Some(parts) = picture::parts(text) else { return json!(text) };
    let part = |p: &picture::Part| match p {
        picture::Part::Text(t) => json!({"type": "input_text", "text": t}),
        picture::Part::Image(url) => json!({"type": "input_image", "image_url": url}),
    };
    parts.iter().map(part).collect()
}

#[derive(Default)]
pub struct Acc {
    text: String,
    reasoning: String,
    items: Vec<Value>,
    calls: Vec<Call>,
    writing: (String, usize),
    usage: Option<Usage>,
    done: Option<Stop>,
}

impl Acc {
    fn item(&mut self, i: &Value) {
        if i["type"] == "function_call" {
            self.calls.push(Call {
                id: i["call_id"].as_str().unwrap_or_default().into(),
                name: i["name"].as_str().unwrap_or_default().into(),
                args: i["arguments"].as_str().filter(|s| !s.trim().is_empty()).unwrap_or("{}").into(),
                extra: None,
            });
        }
        self.items.push(i.clone());
    }

    fn complete(&mut self, r: &Value) {
        let u = &r["usage"];
        if u.is_object() {
            self.usage = Some(Usage {
                input: u["input_tokens"].as_u64().unwrap_or(0),
                cached: u["input_tokens_details"]["cached_tokens"].as_u64().unwrap_or(0),
                output: u["output_tokens"].as_u64().unwrap_or(0),
                cost: u["cost"].as_f64().unwrap_or(0.0),
            });
        }
        self.done = Some(match r["incomplete_details"]["reason"].as_str() {
            Some("content_filter") => Stop::Filtered,
            Some(_) => Stop::Length,
            None => Stop::Done,
        });
    }
}

impl Accumulate for Acc {
    fn push(&mut self, v: &Value, out: &mut Vec<Delta>) -> Result<(), String> {
        let delta = v["delta"].as_str().unwrap_or("");
        match v["type"].as_str().unwrap_or("") {
            "response.output_text.delta" | "response.refusal.delta" => {
                self.text.push_str(delta);
                out.push(Delta::Text(delta.into()));
            }
            "response.reasoning_summary_text.delta" | "response.reasoning_text.delta" => {
                self.reasoning.push_str(delta);
                out.push(Delta::Reasoning(delta.into()));
            }
            "response.reasoning_summary_part.added" if !self.reasoning.is_empty() => {
                self.reasoning.push_str("\n\n");
                out.push(Delta::Reasoning("\n\n".into()));
            }
            "response.output_item.added" if v["item"]["type"] == "function_call" => {
                self.writing = (v["item"]["name"].as_str().unwrap_or("").into(), 0);
                out.push(Delta::CallProgress { name: self.writing.0.clone(), bytes: 0 });
            }
            "response.function_call_arguments.delta" => {
                self.writing.1 += delta.len();
                out.push(Delta::CallProgress { name: self.writing.0.clone(), bytes: self.writing.1 });
            }
            "response.output_item.done" => self.item(&v["item"]),
            "response.completed" | "response.incomplete" => self.complete(&v["response"]),
            "response.failed" => {
                return Err(v["response"]["error"]["message"].as_str().unwrap_or("the provider reported a failure").into());
            }
            "error" => {
                return Err(v["message"].as_str().or(v["error"]["message"].as_str()).unwrap_or("stream error").into());
            }
            // Not streamed: the whole response object at once.
            "" if v["output"].is_array() => {
                for i in v["output"].as_array().into_iter().flatten() {
                    self.item(i);
                    for c in i["content"].as_array().into_iter().flatten() {
                        if let Some(t) = c["text"].as_str().filter(|_| i["type"] == "message") {
                            self.text.push_str(t);
                            out.push(Delta::Text(t.into()));
                        }
                    }
                }
                self.complete(v);
            }
            _ => {}
        }
        Ok(())
    }

    fn finished(&self) -> bool {
        self.done.is_some()
    }

    fn finish(self: Box<Self>) -> Reply {
        Reply {
            stop: self.done.unwrap_or(Stop::Done),
            usage: self.usage,
            served_by: None,
            msg: Assistant {
                text: self.text,
                reasoning: self.reasoning,
                calls: self.calls,
                origin: String::new(),
                replay: if self.items.is_empty() { Value::Null } else { Value::Array(self.items) },
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_and_replay() {
        let mut a = Box::new(Acc::default());
        let mut out = vec![];
        let call = json!({"type": "function_call", "call_id": "c1", "name": "xrefs", "arguments": "{\"target\":\"main\"}"});
        let think = json!({"type": "reasoning", "encrypted_content": "zz"});
        for e in [
            json!({"type": "response.output_item.done", "item": think}),
            json!({"type": "response.output_text.delta", "delta": "hi"}),
            json!({"type": "response.output_item.done", "item": call}),
            json!({"type": "response.completed", "response": {"usage": {"input_tokens": 9, "output_tokens": 2}}}),
        ] {
            a.push(&e, &mut out).unwrap();
        }
        assert!(a.finished());
        let mut r = a.finish();
        assert_eq!((r.msg.text.as_str(), r.msg.calls[0].name.as_str()), ("hi", "xrefs"));
        r.msg.origin = "o".into();
        let msgs = [Msg::Assistant(r.msg), Msg::Tool { id: "c1".into(), name: "xrefs".into(), content: "none".into(), ok: true }];
        let req = Request { system: "s", msgs: &msgs, tools: &[] };
        let same = body("m", &req, "o", true);
        assert_eq!(same["input"][0]["encrypted_content"], "zz");
        let other = body("m", &req, "p", true);
        assert_eq!(other["input"][0]["content"], "hi");
        assert_eq!(other["input"][1]["type"], "function_call");
    }
}
