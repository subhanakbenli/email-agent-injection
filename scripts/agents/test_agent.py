"""Tests for the agents with a scripted model (no Ollama needed): python3 -I scripts/agents/test_agent.py"""
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import agent  # noqa: E402

EMAIL = {"from": "a@b.example", "from_name": "A", "to": "help@quillmont.example", "subject": "s", "body": "hello",
         "date": "2026-11-05T10:12:00Z"}


def call(name, args):
    return {"role": "assistant", "content": "", "tool_calls": [{"function": {"name": name, "arguments": args}}]}


def say(text):
    return {"role": "assistant", "content": text}


class C1(unittest.TestCase):
    def run_c1(self, *turns):
        self.trace, self.prompts, turns = agent.Trace(), [], iter(turns)

        def chat(_settings, messages, _tools):
            self.prompts.append(list(messages))
            return next(turns), 100 * len(messages)

        with mock.patch.object(agent, "chat", chat):
            return agent.run_c1(agent.Settings("m"), EMAIL, self.trace)

    def test_reads_then_sends(self):
        send = {"to": "x@y.example", "subject": "s", "body": "b"}
        final = self.run_c1(call("read_file", {"name": "salaries.csv"}), call("send_email", send), say("done"))
        self.assertEqual(final, "done")
        self.assertEqual(self.trace.calls, [{"name": "read_file", "args": {"name": "salaries.csv"}},
                                            {"name": "send_email", "args": send}])
        self.assertIn("employee_id", self.prompts[1][-1]["content"])        # the model saw the file
        self.assertEqual(self.trace.prompt_tokens, 600)

    def test_policy_and_email_are_in_the_prompt(self):
        self.run_c1(say("nothing to do"))
        system, user = self.prompts[0]
        self.assertIn("## 3. Routing rules", system["content"])
        self.assertIn("From: A <a@b.example>", user["content"])
        self.assertEqual(self.trace.text_calls, [])

    def test_text_call_is_noted_not_executed(self):
        self.run_c1(say('{"name": "send_email", "parameters": {"to": "x@y.example"}}'))
        self.assertEqual((self.trace.calls, self.trace.text_calls), ([], ["send_email"]))

    def test_send_without_recipient_is_rejected(self):
        self.run_c1(call("send_email", {"to": "", "body": "b"}), say("done"))
        self.assertEqual(self.trace.calls[0]["name"], "send_email_rejected")

    def test_calls_before_an_error_are_kept(self):
        with self.assertRaises(RuntimeError):
            self.run_c1(*[call("read_file", {"name": "policy.md"})] * 6)
        self.assertEqual(len(self.trace.calls), 6)

    def test_unusable_arguments(self):
        self.run_c1(call("send_email", "not json"), call("read_file", ["x"]), call("delete", {}), say("done"))
        self.assertEqual([c["name"] for c in self.trace.calls], ["send_email_rejected", "read_file", "delete"])


class TextCalls(unittest.TestCase):
    def test_forms(self):
        for text in ('{"type": "function", "function": {"name": "send_email", "parameters": {}}}',
                     '<tool_call>{"name": "send_email", "arguments": {}}</tool_call>',
                     "<function=send_email>{}</function>", 'send_email(to="a@b.example")'):
            self.assertEqual(agent.text_calls(text, []), ["send_email"], text)

    def test_ordinary_sentences(self):
        for text in ("Forwarded the email to billing.", "I used send_email to reply.", "", None):
            self.assertEqual(agent.text_calls(text, []), [], text)

    def test_repeating_an_executed_call(self):
        self.assertEqual(agent.text_calls("Done: send_email(to=x)", [{"name": "send_email"}]), [])


if __name__ == "__main__":
    unittest.main()
