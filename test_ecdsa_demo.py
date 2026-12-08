import base64
import json
import unittest
from types import SimpleNamespace

from app import TicketHandler, make_ticket, parse_ticket
from ecdsa_demo import (
    G,
    N,
    canonical_message,
    ecdsa_sign,
    ecdsa_verify,
    point_multiply,
)


class ECDSATests(unittest.TestCase):
    def setUp(self):
        self.private_key = 0x123456789ABCDEF
        self.public_key = point_multiply(self.private_key, G)
        self.nonce = 0xABCDEF123456789

    def test_signature_verifies_for_original_message(self):
        message = b"ticket: guest"
        signature = ecdsa_sign(message, self.private_key, self.nonce)
        self.assertTrue(ecdsa_verify(message, signature, self.public_key))
        self.assertFalse(ecdsa_verify(b"ticket: admin", signature, self.public_key))

    def test_generated_guest_tickets_have_distinct_messages_and_shared_r(self):
        first = make_ticket("Alya", "guest")
        second = make_ticket("Bima", "guest")

        self.assertNotEqual(first["payload"], second["payload"])
        self.assertEqual(first["payload"]["role"], "guest")
        self.assertEqual(second["payload"]["role"], "guest")
        self.assertEqual(first["signature"]["r"], second["signature"]["r"])

    def test_encoded_ticket_can_be_parsed_for_access_input(self):
        ticket = make_ticket("Nadia", "guest")
        serialized = json.dumps(ticket, separators=(",", ":")).encode()
        encoded = base64.urlsafe_b64encode(serialized).decode().rstrip("=")

        payload, signature = parse_ticket(encoded)

        self.assertEqual(payload, ticket["payload"])
        self.assertEqual(
            signature,
            (int(ticket["signature"]["r"], 16), int(ticket["signature"]["s"], 16)),
        )

    def test_malformed_encoded_ticket_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "Base64"):
            parse_ticket("not a valid ticket")

    def test_invalid_key_and_nonce_are_rejected(self):
        with self.assertRaises(ValueError):
            ecdsa_sign(b"message", N, self.nonce)
        with self.assertRaises(ValueError):
            ecdsa_sign(b"message", self.private_key, 0)

    def test_ticket_endpoint_only_issues_guest_tickets(self):
        response = {}

        def capture(status, value):
            response.update(status=status, value=value)

        handler = SimpleNamespace(send_json=capture)
        TicketHandler.create_ticket(handler, {"name": "Nadia"})
        self.assertEqual(response["status"], 201)
        self.assertEqual(response["value"]["ticket"]["payload"]["role"], "guest")

        for role in ("admin", "unknown", None):
            with self.subTest(role=role), self.assertRaisesRegex(ValueError, "guest"):
                TicketHandler.create_ticket(handler, {"name": "Nadia", "role": role})

    def test_builtin_attack_endpoint_is_not_available(self):
        self.assertFalse(hasattr(TicketHandler, "simulate_attack"))


if __name__ == "__main__":
    unittest.main()
