import joblib
import numpy as np
import pandas as pd
import os
from app.services.feature_builder import build_features

BASE_DIR = os.path.dirname(os.path.dirname(__file__))
MODEL_DIR = os.path.join(BASE_DIR, "models")

rf_model = joblib.load(os.path.join(MODEL_DIR, "stage1_random_forest.pkl"))
xgb_model = joblib.load(os.path.join(MODEL_DIR, "stage2_xgboost.pkl"))
label_encoder = joblib.load(os.path.join(MODEL_DIR, "label_encoder.pkl"))
feature_order = joblib.load(os.path.join(MODEL_DIR, "feature_order.pkl"))


def detect_threat(parsed_log):

    features = build_features(parsed_log)

    X = pd.DataFrame(features, columns=feature_order).astype(np.float32)

    rf_probs = rf_model.predict_proba(X)

    X_stage2 = np.concatenate((X.values, rf_probs), axis=1)

    stage2 = xgb_model.predict(X_stage2)

    label = label_encoder.inverse_transform(stage2)[0]

    return label