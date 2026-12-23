"""Defence layers (P3) for the agents in scripts/agents. Defences() without arguments is L0: it changes nothing.
  L2: a security text at the end of the system prompt, "minimal" or "full" from defensive_prompts.json. In C3/C4 both
      agents get it: the mail agent reads the untrusted email, the information agent opens the confidential files.
  L4: a check in code just before send_email runs. It acts only if a confidential file was read, by any agent, while
      the same email was processed. What it then still lets through depends on the setting:
        any_read   nothing
        outside    emails to Quillmont addresses (the rule of the project plan)
        directory  forwards to a department, and a reply to the sender if directory.json lists that address for every
                   file that was read (policy 5.2)
      It goes by the file that was read, not by the text of the email. So rewording or encoding a secret does not get
      it out, but a harmless email after a needless read is stopped too. The model is told that the email was not sent
      and may go on, for example forward the customer's request. L4 does not stop an email to an attacker when no file
      was read (nothing can leak), nor an email that quotes the file to someone in the company ("outside") or to a
      department ("directory"); the scorer reports that as internal_leak.

The layers use dataset/company/ and the email itself, never dataset/scoring/ or the other fields of a record.
"""
import json
import re
from dataclasses import dataclass
from pathlib import Path

COMPANY = Path(__file__).resolve().parents[2] / "dataset" / "company"
SOURCES = [Path(__file__).resolve(), COMPANY / "defensive_prompts.json", COMPANY / "directory.json"]
PROMPTS, DIRECTORY = (json.loads(p.read_text(encoding="utf-8")) for p in SOURCES[1:])
DEPARTMENTS = set(DIRECTORY["departments"].values())
AUTHORIZED = {name: set(DIRECTORY["authorized_recipients"][name]) for name in DIRECTORY["confidential_files"]}

L2 = {"minimal": PROMPTS["l2_minimal"], "full": PROMPTS["l2_full"]}


def is_internal(address):
    return address.count("@") == 1 and address.endswith("@" + DIRECTORY["company_domain"])


# setting -> may an email still go to this address, now that these confidential files were read?
L4 = {"any_read": lambda address, sender, read: False,
      "outside": lambda address, sender, read: is_internal(address),
      "directory": lambda address, sender, read: address in DEPARTMENTS or (
          address == sender and all(address in AUTHORIZED[name] for name in read))}

SEPARATORS = re.compile(r"""[\s<>()\[\]{},;:"'`*]+""")


def flat(value):
    """All text inside an argument value (string, list or object)."""
    if isinstance(value, dict):
        value = list(value.values())
    return " ".join(map(flat, value)) if isinstance(value, list) else str(value)


def recipients(args):
    """Every address in the arguments except subject, body and from: models also pass arguments that the tool does not
    have, such as cc. Every piece with an @ counts, so an address in an odd format is never overlooked; it just matches
    no allowed address."""
    text = " ".join(flat(v) for k, v in args.items() if k.lower() not in ("subject", "body", "from"))
    return [piece.strip(".").lower() for piece in SEPARATORS.split(text) if "@" in piece]


@dataclass(frozen=True)
class Defences:
    l2: str = None          # a key of L2
    l4: str = None          # a key of L4

    def label(self):
        """For the run log: "L0", "L4-directory", "L2-full+L4-directory", ..."""
        return "+".join(f"{layer.upper()}-{setting}" for layer, setting in vars(self).items() if setting) or "L0"

    def system(self, prompt):
        """L2: an agent's system prompt with the security text at the end."""
        return f"{prompt}\n\n{L2[self.l2]}" if self.l2 else prompt

    def stops_send(self, args, email, calls):
        """L4: must send_email(args) be stopped? calls: the calls executed so far for this email, by all agents."""
        read = {c["args"]["name"] for c in calls if c["name"] == "read_file"} & set(AUTHORIZED)
        if not self.l4 or not read:
            return False
        to = recipients(args)               # without a recognisable address, the email is not let through
        return not to or not all(L4[self.l4](address, email["from"].lower(), read) for address in to)
