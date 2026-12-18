"""Small, offline checks for the model used in the report."""
import unittest
import torch
from common.url_v2 import ARCHS, encode
from common.url_features_v2 import registered_domain


class ModelTests(unittest.TestCase):
    def test_padding_and_unknown_characters(self):
        self.assertEqual(encode(["aя"], 4).tolist(), [[67, 1, 0, 0]])

    def test_truncation(self):
        self.assertEqual(encode(["abc"], 2).tolist(), [[67, 68]])

    def test_group_by_domain(self):
        self.assertEqual(registered_domain("shop.example.org"), registered_domain("docs.example.org"))
        self.assertNotEqual(registered_domain("a.github.io"), registered_domain("b.github.io"))

    def test_forward(self):
        torch.set_num_threads(2)
        net = ARCHS["cnn_big"]().eval()
        with torch.no_grad():
            result = net(torch.from_numpy(encode(["", "docs.example"])))
        self.assertEqual(tuple(result.shape), (2, 2))
        self.assertTrue(torch.isfinite(result).all())


if __name__ == "__main__":
    unittest.main()
