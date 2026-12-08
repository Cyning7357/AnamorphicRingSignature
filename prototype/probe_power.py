# -*- coding: utf-8 -*-
"""Signer probe with statistical power.

The probe is the strongest key-less distinguisher we found: for each signature
it picks the branch whose response has the smallest infinity norm and guesses
that branch is the signer.  Under the enlarged-mask sampler the responses are
exchangeable, so the theoretical success probability is exactly 1/n.  This
script therefore reports the probe accuracy with a Wilson interval and a
two-one-sided-test (TOST) equivalence check against 1/n, so that a null result
can be stated as an equivalence claim instead of "not significant".

The shrunk-mask sampler (the bug corrected in the construction) is kept as a
negative control: it must stay clearly above chance.

Run:  python probe_power.py [--trials 5000]
Out:  results/probe_fix.json   (schema extended, old keys kept)
"""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path

import numpy as np

import veil_core as vc

OUT = Path(__file__).with_name("results")


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    p = k / n
    d = 1.0 + z * z / n
    c = p + z * z / (2 * n)
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (c - h) / d, (c + h) / d


def tost(k: int, n: int, p0: float, delta: float) -> tuple[float, float]:
    """One-sided p-values for H0: p <= p0-delta and H0: p >= p0+delta."""
    p = k / n
    lo, hi = p0 - delta, p0 + delta
    se_lo = math.sqrt(lo * (1 - lo) / n)
    se_hi = math.sqrt(hi * (1 - hi) / n)
    z_lo = (p - lo) / se_lo
    z_hi = (hi - p) / se_hi
    # p-value = P[Z >= z], i.e. the upper tail of the standard normal
    return 0.5 * math.erfc(z_lo / math.sqrt(2)), 0.5 * math.erfc(z_hi / math.sqrt(2))


def probe_acc(p: vc.Params, sigs) -> int:
    return sum(int(np.argmin([int(np.max(np.abs(z))) for z in s.zs])) == pi
               for s, pi in sigs)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=20000)
    ap.add_argument("--tapered-trials", type=int, default=5000)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--delta", type=float, default=0.02)
    args = ap.parse_args()

    rng = np.random.default_rng(args.seed)
    rows, reject = [], []
    for t in (18, 19, 20, 21):
        p = vc.Params(n=4, t=t)
        # analytic rejection rate of the enlarged-mask sampler
        reject.append({"t": t, "p": 1.0 - (p.H / (p.H + p.M)) ** (p.l * p.d)})
        keys = vc.keygen(p, rng)
        for sampler in ("tapered", "uniform"):
            n = args.trials if sampler == "uniform" else args.tapered_trials
            sigs = []
            while len(sigs) < n:
                pi = int(rng.integers(0, p.n))
                s = vc.sign(keys, pi, b"m", embed=None, rng=rng, epoch=1,
                            root=bytes(32), sampler=sampler)
                if s is not None:
                    sigs.append((s, pi))
            k = probe_acc(p, sigs)
            lo, hi = wilson(k, n)
            p_lo, p_hi = tost(k, n, 0.25, args.delta)
            rows.append({
                "t": t,
                "sampler": sampler,
                "probe": k / n,
                "se": math.sqrt(0.25 * 0.75 / n),
                "trials": n,
                "ci_lo": lo,
                "ci_hi": hi,
                "p_tost_low": p_lo,
                "p_tost_high": p_hi,
                "equivalent": bool(lo >= 0.25 - args.delta and hi <= 0.25 + args.delta),
            })
            print(f"t={t} {sampler:7s} probe={k / n:.4f} (n={n}) "
                  f"CI=[{lo:.4f},{hi:.4f}] equiv={rows[-1]['equivalent']}")

    out = {"n": 4, "trials": args.trials, "delta": args.delta,
           "chance": 0.25, "rows": rows, "reject": reject}
    OUT.mkdir(exist_ok=True)
    (OUT / "probe_fix.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print("wrote results/probe_fix.json")


if __name__ == "__main__":
    main()
