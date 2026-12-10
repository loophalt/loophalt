"""DESER001 fixture (issue #479): pickle-backed loaders beyond pickle
itself — torch.load / joblib.load unpickle by design, and numpy.load
with allow_pickle=True does too. torch.jit.load is TorchScript, not
pickle, and stays out of scope."""

import sys

import joblib
import numpy
import numpy as np
import torch

model = torch.load(sys.argv[1])
clf = joblib.load(sys.argv[2])
arr = np.load(sys.argv[3], allow_pickle=True)
arr2 = numpy.load(sys.argv[4], allow_pickle=True)
arr3 = np.load(
    sys.argv[5], allow_pickle=True)
path = sys.argv[6]
model2 = torch.load(path)

# Silent: literal paths are inert, allow_pickle=False (the default) is
# safe, and TorchScript is not pickle.
safe_model = torch.load("model.pt")
safe_clf = joblib.load("clf.pkl")
safe_arr = np.load(open("data.npy", "rb"), allow_pickle=False)
safe_arr2 = np.load(open("data.npy", "rb"))
safe_jit = torch.jit.load(sys.argv[7])
