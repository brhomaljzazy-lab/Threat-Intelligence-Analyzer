"""Portable ThreatTag predictor: rebuilds the TF-IDF + linear-SVC pipeline from threattag_model.json
(no pickle, so it does not depend on the scikit-learn version that trained the model)."""
import json, itertools, re
import numpy as np
from scipy import sparse
from sklearn.feature_extraction.text import TfidfVectorizer

class ThreatTag:
    def __init__(self, path):
        d = json.load(open(path))
        self.classes = d['classes']; self.k = len(self.classes)
        self.vocab = d['vocabulary']; self.idf = np.array(d['idf'], dtype=np.float64)
        self.analyzer = TfidfVectorizer(analyzer=d['analyzer'], ngram_range=tuple(d['ngram_range']),
                                        lowercase=d['lowercase']).build_analyzer()
        r, c, v = zip(*d['coef_nnz'])
        self.coef = sparse.csr_matrix((v, (r, c)), shape=tuple(d['coef_shape']), dtype=np.float64)
        self.intercept = np.array(d['intercept'], dtype=np.float64)
        self.pairs = list(itertools.combinations(range(self.k), 2))
        self.train_terms = d['terms']; self.train_pred = d['term_predictions']

    def _vec(self, texts):
        rows, cols, vals = [], [], []
        for i, t in enumerate(texts):
            cnt = {}
            for g in self.analyzer(t):
                j = self.vocab.get(g)
                if j is not None: cnt[j] = cnt.get(j, 0) + 1
            for j, n in cnt.items():
                rows.append(i); cols.append(j); vals.append(n * self.idf[j])
        X = sparse.csr_matrix((vals, (rows, cols)), shape=(len(texts), len(self.idf)))
        norm = np.sqrt(X.multiply(X).sum(axis=1)).A1; norm[norm == 0] = 1
        return sparse.diags(1 / norm) @ X

    def scores(self, texts):
        """Return (votes, margins) from the one-vs-one SVM."""
        dec = (self._vec(texts) @ self.coef.T).toarray() + self.intercept   # n x 36
        votes = np.zeros((len(texts), self.k)); conf = np.zeros_like(votes)
        for p, (i, j) in enumerate(self.pairs):
            win_i = dec[:, p] > 0
            votes[win_i, i] += 1; votes[~win_i, j] += 1
            conf[:, i] += dec[:, p]; conf[:, j] -= dec[:, p]
        return votes, conf

    def predict(self, texts):
        votes, conf = self.scores(texts)
        return [self.classes[i] for i in np.argmax(votes + conf / (3 * (np.abs(conf).max(axis=1, keepdims=True) + 1e-9)), axis=1)]

    def predict_with_confidence(self, texts):
        votes, conf = self.scores(texts)
        order = np.argsort(-(votes + conf / (3 * (np.abs(conf).max(axis=1, keepdims=True) + 1e-9))), axis=1)
        out = []
        for n in range(len(texts)):
            b, s = order[n][0], order[n][1]
            out.append((self.classes[b], int(votes[n, b]), self.classes[s]))
        return out
