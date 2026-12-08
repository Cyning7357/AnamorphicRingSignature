"""Price the MSIS instances behind the paper.

Two instances matter:

  key recovery   a short s with A s = t, bound 2^t  ->  m = l*d, beta = 2^t
  forking        a short kernel vector (u, v) with A u = v t,
                 bound 2(H+M)                        ->  m = l*d + d

The second is the one the unforgeability reduction (Section VI-C) extracts
from; it has k*d more rows and a wider bound, so it is weaker.

Run:  export PATH=~/miniforge3/bin:$PATH; cp estimator/est_kernel.py ~/k.py;
      cd ~ && PYTHONPATH=~/lattice-estimator ~/miniforge3/bin/sage ~/k.py
"""
import math
from estimator import SIS

Q = 2 ** 23 - 2 ** 13 + 1
D, TAU, ETA = 256, 39, 1
M = TAU * ETA


def bits(n, m, bound):
    params = SIS.Parameters(n=n, m=m, q=Q, length_bound=bound, norm=float("inf"))
    res = SIS.estimate(params)
    rops = [v["rop"] for v in res.values() if v["rop"] != float("inf")]
    return math.log2(float(min(rops))) if rops else float("inf")


def report(k, l, t):
    H = 2 ** (t - 1)
    n = k * D
    kr = bits(n, l * D, 2 ** t)
    kn = bits(n, l * D + D, 2 * (H + M))
    print(f"k={k} l={l} t={t}: key-recovery {kr:.1f} bit | kernel {kn:.1f} bit", flush=True)
    return {"k": k, "l": l, "t": t, "key_recovery_bits": round(float(kr), 1),
            "kernel_n": n, "kernel_m": l * D + D, "kernel_bound": 2 * (H + M),
            "kernel_bits": round(float(kn), 1)}


# sage runs this file as `eval(compile(...))`, so there is no __main__ guard.
rows = [report(3, 4, t) for t in (18, 19, 20, 21)]
alts = [report(4, 5, t) for t in (18, 19)]
alts.append(report(4, 4, 19))
import json
print(json.dumps({"paper": rows, "alternatives": alts}, indent=1))
