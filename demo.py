"""Offline forward/backward pass on synthetic names. No network or weights."""
import torch
from common.url_v2 import ARCHS, encode


def main():
    torch.manual_seed(42)
    torch.set_num_threads(2)
    urls = ["docs.example/help", "notice.invalid/test", "shop.example", "sample.invalid"]
    batch = torch.from_numpy(encode(urls))
    model = ARCHS["cnn_big"]()
    parameters = sum(p.numel() for p in model.parameters())
    assert parameters == 1_474_498
    logits = model(batch)
    assert logits.shape == (4, 2)
    loss = torch.nn.functional.cross_entropy(logits, torch.tensor([0, 1, 0, 1]))
    loss.backward()
    assert all(p.grad is not None and torch.isfinite(p.grad).all() for p in model.parameters())
    print(f"Parameters: {parameters:,} | input: {tuple(batch.shape)} | logits: {tuple(logits.shape)}")
    print("Forward and backward OK. Random weights, no phishing verdicts.")


if __name__ == "__main__":
    main()
