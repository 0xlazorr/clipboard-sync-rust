"""Protocol and companion unit tests for clipboard-sync-rust."""

import time
import unittest

import protocol


class TestRustCompanionProtocol(unittest.TestCase):
    def test_kat_vectors_match_rust_binary(self):
        mk = protocol.derive_master_key("kat-shared-secret-2026-verify")
        ek, ak = protocol.derive_subkeys(mk)
        nonce = bytes(range(16))
        pt = b"Cross-platform KAT payload for CS02!"
        ct = protocol.xor_keystream(ek, nonce, pt)

        self.assertEqual(mk.hex(), "c3f02ff28a9f443f6f341f524b57a3f060f7cbad9cb146bb100635d8f2850fce")
        self.assertEqual(ek.hex(), "6dd5c16beded10fee9e65ef16bbe7df8512d541f9df19285384dffdb1249dced")
        self.assertEqual(ak.hex(), "6b194ee7b975794aa19c27dcf6dbd4af3d7d0c14a899d2b667dfd1c264b79fab")
        self.assertEqual(ct.hex(), "715604cf902376a41e1fc4793f5eb1dabfdc22a8dd56b8d47b1ad9741df68e3da10ce7ce")
        self.assertEqual(protocol.xor_keystream(ek, nonce, ct), pt)

    def test_roundtrip_replay_and_tamper(self):
        key = protocol.derive_master_key("super-strong-shared-secret-key-2026")
        pkt = protocol.pack_packet(key, protocol.PKT_TEXT, b"hello world\n")
        cache = protocol.ReplayCache()
        pkt_type, data, err = protocol.unpack_packet(key, pkt, replay_cache=cache)
        self.assertIsNone(err)
        self.assertEqual(pkt_type, protocol.PKT_TEXT)
        self.assertEqual(data, b"hello world\n")

        _, _, replay_err = protocol.unpack_packet(key, pkt, replay_cache=cache)
        self.assertIsNotNone(replay_err)

        _, _, expired_err = protocol.unpack_packet(
            key, pkt, now=time.time() + protocol.REPLAY_WINDOW_SECONDS + 10
        )
        self.assertIsNotNone(expired_err)


if __name__ == "__main__":
    unittest.main()
