//! Strict-UTF-8 SSE framing, split CRLF, Mode A per-event
//! independent `doc_index` documents, Mode B discriminator & singleton-array
//! ambiguity guards, `[DONE]` terminal rules, and `SseEofPolicy` tail precedence.

use partial_json_patch::{
    BatchLogReplayer, BatchPhase, DiscriminatorRule, ErrorCode, ErrorLayer, JsonNumber, JsonValue,
    ParserConfig, ParserLimits, ProvisionalRoot, ReplayOptions, ScalarDiscriminator,
    SseEnvelopeConfig, SseEofPolicy, SseJsonPatcher,
};

#[test]
fn sse_split_crlf_all_1024_and_16384_partitions_and_leading_bom() {
    // SSE partition fixture (1): `b"data: 1\r\n\r\n"` (11 B -> 2^10 = 1,024 partitions)
    let frame = b"data: 1\r\n\r\n";
    let n = frame.len();
    assert_eq!(n, 11);
    let mut count_1024 = 0usize;
    for mask in 0..(1usize << (n - 1)) {
        count_1024 += 1;
        let mut sse = SseJsonPatcher::json_per_event(ParserConfig::default());
        let mut batches = Vec::new();
        let mut docs = Vec::new();
        let mut start = 0usize;
        for i in 0..(n - 1) {
            if (mask & (1 << i)) != 0 {
                let out = sse.push(&frame[start..=i]).unwrap();
                batches.extend(out.batches);
                docs.extend(out.completed_documents);
                start = i + 1;
            }
        }
        let out = sse.push(&frame[start..]).unwrap();
        batches.extend(out.batches);
        docs.extend(out.completed_documents);
        sse.finish().unwrap();

        assert_eq!(docs.len(), 1);
        assert_eq!(docs[0].doc_index, 0);
        assert_eq!(
            docs[0].document.as_ref().unwrap().value(),
            &JsonValue::Number(JsonNumber::U64(1))
        );
        assert!(batches
            .iter()
            .any(|b| b.doc_index == Some(0) && b.phase == BatchPhase::Complete));

        let mut replayer = BatchLogReplayer::new(ReplayOptions::default());
        for b in batches {
            replayer.apply_parsed_batch(b).unwrap();
        }
        let replayed = replayer.finish().unwrap();
        assert_eq!(replayed, vec![JsonValue::Number(JsonNumber::U64(1))]);
    }
    assert_eq!(count_1024, 1_024);

    // SSE partition fixture (2): `b":ok\r\ndata: {}\n\n"` (15 B -> 2^14 = 16,384 partitions)
    let comment_and_obj = b":ok\r\ndata: {}\n\n";
    let m = comment_and_obj.len();
    assert_eq!(m, 15);
    let mut count_16384 = 0usize;
    for mask in 0..(1usize << (m - 1)) {
        count_16384 += 1;
        let mut sse = SseJsonPatcher::json_per_event(ParserConfig::default());
        let mut batches = Vec::new();
        let mut docs = Vec::new();
        let mut start = 0usize;
        for i in 0..(m - 1) {
            if (mask & (1 << i)) != 0 {
                let out = sse.push(&comment_and_obj[start..=i]).unwrap();
                batches.extend(out.batches);
                docs.extend(out.completed_documents);
                start = i + 1;
            }
        }
        let out = sse.push(&comment_and_obj[start..]).unwrap();
        batches.extend(out.batches);
        docs.extend(out.completed_documents);
        sse.finish().unwrap();

        assert_eq!(docs.len(), 1);
        assert_eq!(docs[0].doc_index, 0);
        assert_eq!(docs[0].document.as_ref().unwrap().to_canonical_json(), "{}");
        assert!(batches
            .iter()
            .any(|b| b.doc_index == Some(0) && b.phase == BatchPhase::Complete));

        let mut replayer = BatchLogReplayer::new(ReplayOptions::default());
        for b in batches {
            replayer.apply_parsed_batch(b).unwrap();
        }
        let replayed = replayer.finish().unwrap();
        assert_eq!(replayed, vec![JsonValue::empty_object()]);
    }
    assert_eq!(count_16384, 16_384);

    // Leading UTF-8 BOM at byte 0 is stripped even across 1-byte splits; comments/event-only lines dispatch nothing:
    let with_bom = b"\xEF\xBB\xBF: keep-alive\r\nevent: ping\r\n\r\ndata: {\"ok\":true}\n\n";
    let mut sse = SseJsonPatcher::json_per_event(ParserConfig::default());
    let mut completed = Vec::new();
    for &b in with_bom {
        let out = sse.push(std::slice::from_ref(&b)).unwrap();
        completed.extend(out.completed_documents);
    }
    sse.finish().unwrap();
    assert_eq!(completed.len(), 1);
    assert_eq!(
        completed[0].document.as_ref().unwrap().to_canonical_json(),
        "{\"ok\":true}"
    );
}

#[test]
fn mode_a_two_scalars_all_131072_partitions_root_null_and_replay_framing() {
    // SSE partition fixture (3): `b"data: 1\r\rdata: 2\n\n"` (18 B -> 2^17 = 131,072 exhaustive partitions)
    // Yields two independent documents `[1, 2]` (never `12`) with monotone doc_index 0 and 1.
    let input = b"data: 1\r\rdata: 2\n\n";
    let n = input.len();
    assert_eq!(n, 18);
    let mut count_131072 = 0usize;
    let mut sse = SseJsonPatcher::json_per_event(ParserConfig::default());

    for mask in 0..(1usize << (n - 1)) {
        count_131072 += 1;
        sse.reset();
        let mut all_batches = Vec::new();
        let mut docs = Vec::new();
        let mut start = 0usize;
        for i in 0..(n - 1) {
            if (mask & (1 << i)) != 0 {
                let out = sse.push(&input[start..=i]).unwrap();
                all_batches.extend(out.batches);
                docs.extend(out.completed_documents);
                start = i + 1;
            }
        }
        let out = sse.push(&input[start..]).unwrap();
        all_batches.extend(out.batches);
        docs.extend(out.completed_documents);
        sse.finish().unwrap();

        assert_eq!(docs.len(), 2);
        assert_eq!(docs[0].doc_index, 0);
        assert_eq!(docs[0].document.as_ref().unwrap().to_canonical_json(), "1");
        assert_eq!(docs[1].doc_index, 1);
        assert_eq!(docs[1].document.as_ref().unwrap().to_canonical_json(), "2");
        assert!(all_batches
            .iter()
            .any(|b| b.doc_index == Some(0) && b.phase == BatchPhase::Complete));
        assert!(all_batches
            .iter()
            .any(|b| b.doc_index == Some(1) && b.phase == BatchPhase::Complete));

        // Replay via BatchLogReplayer produces BOTH documents `[1, 2]`, never overwriting doc 0!
        let mut replayer = BatchLogReplayer::new(ReplayOptions::default());
        for batch in all_batches {
            replayer.apply_parsed_batch(batch).unwrap();
        }
        let replayed_docs = replayer.finish().unwrap();
        assert_eq!(replayed_docs.len(), 2);
        assert_eq!(replayed_docs[0].to_canonical_json(), "1");
        assert_eq!(replayed_docs[1].to_canonical_json(), "2");
    }
    assert_eq!(count_131072, 131_072);

    // Mode A root `null` + `false` + incomplete event rejection:
    {
        let mut sse = SseJsonPatcher::json_per_event(ParserConfig::default());
        let out = sse.push(b"data: null\n\ndata: false\n\n").unwrap();
        sse.finish().unwrap();
        assert_eq!(out.completed_documents.len(), 2);
        assert_eq!(
            out.completed_documents[0]
                .document
                .as_ref()
                .unwrap()
                .value(),
            &JsonValue::Null
        );
        assert_eq!(
            out.completed_documents[1]
                .document
                .as_ref()
                .unwrap()
                .value(),
            &JsonValue::Bool(false)
        );
    }
    {
        let mut sse = SseJsonPatcher::json_per_event(ParserConfig::default());
        let err = sse.push(b"data: {\"unclosed\":1\n\n").unwrap_err();
        assert_eq!(err.code, ErrorCode::UnexpectedEof);
        assert!(matches!(
            err.layer,
            ErrorLayer::InnerJson {
                outer_event_index: 0,
                ..
            }
        ));
    }
}

#[test]
fn mode_b_openai_and_anthropic_discriminator_and_singleton_array_guards() {
    // 1. Valid OpenAI single tool-call fixture across 1-byte and 7-byte chunks:
    let single_trace = include_bytes!("../../../fixtures/sse_envelopes/openai_single_tool.sse");
    for stride in [1usize, 7, 64] {
        let mut sse = SseJsonPatcher::envelope_pointer(
            ParserConfig::default(),
            SseEnvelopeConfig::openai_tool_calls(),
        );
        let mut replayer = BatchLogReplayer::new(ReplayOptions::default());
        for chunk in single_trace.chunks(stride) {
            let out = sse.push(chunk).unwrap();
            for b in out.batches {
                replayer.apply_parsed_batch(b).unwrap();
            }
        }
        let (fin_batch, doc) = sse.finish().unwrap();
        replayer.apply_parsed_batch(fin_batch).unwrap();
        let docs = replayer.finish().unwrap();
        assert_eq!(docs.len(), 1);
        assert_eq!(docs[0].to_canonical_json(), "{\"q\":\"rust\"}");
        assert_eq!(doc.unwrap().to_canonical_json(), "{\"q\":\"rust\"}");
    }

    // 2. OpenAI 2-tool-call discriminator change (`index: 0 -> 1`) fails BEFORE forwarding:
    let collision_trace =
        include_bytes!("../../../fixtures/sse_envelopes/openai_two_call_collision.sse");
    {
        let mut sse = SseJsonPatcher::envelope_pointer(
            ParserConfig::default(),
            SseEnvelopeConfig::openai_tool_calls(),
        );
        // Feed event 0 first (`{"a":`), verify provisional snapshot is `{}`:
        let split_at = collision_trace
            .windows(2)
            .position(|w| w == b"\n\n")
            .unwrap()
            + 2;
        let first_out = sse.push(&collision_trace[..split_at]).unwrap();
        assert_eq!(first_out.batches.len(), 1);
        assert_eq!(
            sse.snapshot_provisional().unwrap().root,
            ProvisionalRoot::Value(JsonValue::empty_object())
        );
        // Feed event 1 (`index: 1`, payload `"{\"b\":1}"`) -> fails BEFORE forwarding any bytes:
        let err = sse.push(&collision_trace[split_at..]).unwrap_err();
        assert_eq!(err.code, ErrorCode::SseEnvelopeIdentityError);
        assert_eq!(err.layer, ErrorLayer::OuterStream);
        assert!(err.partial_output.is_empty());
        assert!(sse.snapshot_provisional().is_none());
    }

    // 3. OpenAI 2 parallel tool_calls in a single event (`tool_calls.len() == 2`) fails closed:
    let two_in_one = b"data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"{\"}},{\"index\":1,\"function\":{\"arguments\":\"}\"}}]}}]}\n\n";
    {
        let mut sse = SseJsonPatcher::envelope_pointer(
            ParserConfig::default(),
            SseEnvelopeConfig::openai_tool_calls(),
        );
        let err = sse.push(two_in_one).unwrap_err();
        assert_eq!(err.code, ErrorCode::SseEnvelopeIdentityError);
        assert_eq!(err.layer, ErrorLayer::OuterStream);
    }

    // 4. Anthropic preset + Exact discriminator rule + post-[DONE] TrailingBytes:
    {
        let cfg = SseEnvelopeConfig::anthropic_content_block()
            .with_discriminator(
                "/index",
                DiscriminatorRule::Exact(ScalarDiscriminator::Number("0".to_owned())),
            )
            .unwrap();
        let mut sse = SseJsonPatcher::envelope_pointer(ParserConfig::default(), cfg);
        sse.push(b"data: {\"index\":0,\"delta\":{\"partial_json\":\"{\\\"x\\\":1}\"}}\n\n")
            .unwrap();
        sse.push(b"data: [DONE]\n\n").unwrap();
        // Comments after [DONE] are legal:
        sse.push(b": comment after done\n\n").unwrap();
        // Further data event after [DONE] fails with TrailingBytes:
        let err = sse.push(b"data: {\"index\":0}\n\n").unwrap_err();
        assert_eq!(err.code, ErrorCode::TrailingBytes);
        assert_eq!(err.layer, ErrorLayer::OuterStream);
    }

    // 5. Invalid envelope JSON & non-string value_pointer:
    {
        let mut sse = SseJsonPatcher::envelope_pointer(
            ParserConfig::default(),
            SseEnvelopeConfig::openai_tool_calls(),
        );
        let err = sse.push(b"data: [1,2,3]\n\n").unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidSseEnvelope);
    }
    {
        let env_cfg = SseEnvelopeConfig::new("/payload").unwrap();
        let mut sse = SseJsonPatcher::envelope_pointer(ParserConfig::default(), env_cfg);
        let err = sse.push(b"data: {\"payload\":123}\n\n").unwrap_err();
        assert_eq!(err.code, ErrorCode::SsePointerTypeMismatch);
    }
}

#[test]
fn sse_invalid_utf8_caps_and_eof_tail_precedence() {
    // Invalid UTF-8 inside SSE comment or data line fails closed (never invents U+FFFD):
    for bad in [
        &b": bad \xFF comment\n\n"[..],
        &b"data: \"\xED\xA0\x80\"\n\n"[..],
    ] {
        let mut sse = SseJsonPatcher::json_per_event(ParserConfig::default());
        let err = sse.push(bad).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidUtf8);
        assert_eq!(err.layer, ErrorLayer::OuterStream);
    }

    // SSE line and event byte caps:
    {
        let mut sse = SseJsonPatcher::json_per_event(ParserConfig {
            limits: ParserLimits {
                max_sse_line_bytes: 5,
                ..ParserLimits::default()
            },
            ..ParserConfig::default()
        });
        let err = sse.push(b":12345\n").unwrap_err();
        assert_eq!(
            (err.code, err.byte_offset),
            (ErrorCode::MaxSseLineBytesExceeded, 5)
        );
    }
    {
        let mut sse = SseJsonPatcher::json_per_event(ParserConfig {
            limits: ParserLimits {
                max_sse_event_bytes: 8,
                ..ParserLimits::default()
            },
            ..ParserConfig::default()
        });
        let err = sse.push(b"data: 1\ndata: 2\n\n").unwrap_err();
        assert_eq!(err.code, ErrorCode::MaxSseEventBytesExceeded);
    }

    // StrictError (default) rejects unfinished SSE tail at EOF:
    {
        let mut sse = SseJsonPatcher::json_per_event(ParserConfig::default());
        sse.push(b"data: 1\n\ndata: 2").unwrap();
        let err = sse.finish().unwrap_err();
        assert_eq!(err.code, ErrorCode::UnexpectedEof);
        assert_eq!(err.layer, ErrorLayer::OuterStream);
    }

    // DiscardIncompleteTail drops valid-UTF-8 unfinished SSE tail without exposing its bytes:
    {
        let mut sse = SseJsonPatcher::json_per_event_with_options(
            ParserConfig::default(),
            None,
            SseEofPolicy::DiscardIncompleteTail,
        );
        let out = sse.push(b"data: 1\n\ndata: {\"unfinished\":").unwrap();
        assert_eq!(out.completed_documents.len(), 1);
        sse.finish().unwrap();
    }

    // DiscardIncompleteTail NEVER blesses incomplete inner JSON from already-dispatched Mode B events:
    {
        let env_cfg = SseEnvelopeConfig::new("/frag")
            .unwrap()
            .with_done_sentinel(None)
            .with_eof_policy(SseEofPolicy::DiscardIncompleteTail);
        let mut sse = SseJsonPatcher::envelope_pointer(ParserConfig::default(), env_cfg);
        sse.push(b"data: {\"frag\":\"{\\\"a\\\":\"}\n\ndata: {\"frag\":\"1\"}")
            .unwrap();
        let err = sse.finish().unwrap_err();
        assert_eq!(err.code, ErrorCode::UnexpectedEof);
        assert!(matches!(err.layer, ErrorLayer::InnerJson { .. }));
    }

    // EOF tail precedence: truncated multi-byte UTF-8 sequence in tail STILL fails with InvalidUtf8
    // even when DiscardIncompleteTail is opted into!
    {
        let mut sse = SseJsonPatcher::json_per_event_with_options(
            ParserConfig::default(),
            None,
            SseEofPolicy::DiscardIncompleteTail,
        );
        sse.push(b"data: 1\n\ndata: \xF0\x9F").unwrap();
        let err = sse.finish().unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidUtf8);
        assert_eq!(err.layer, ErrorLayer::OuterStream);
        assert_eq!(err.byte_offset, 15);
    }
}
