import sys
import torch
import joblib
import numpy
import numpy as np

model = torch.load(sys.argv[1])
clf = joblib.load(sys.argv[2])
arr = numpy.load(sys.argv[3], allow_pickle=True)
arr2 = np.load(sys.argv[4], allow_pickle = True)
arr3 = np.load(
    sys.argv[5], allow_pickle=True)
