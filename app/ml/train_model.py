# app/ml/train_model.py
# Run this once to train the ML model
# Command: python -m app.ml.train_model

import os
import joblib
import nltk
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

nltk.download('stopwords')

SCAM_TEXTS = [
    "donate now urgent emergency act fast limited time",
    "send money immediately bitcoin donation crypto wallet",
    "children are dying you are their only hope act now",
    "verified charity 100% goes to victims guaranteed",
    "wire transfer western union gift card send now urgent",
    "last chance deadline expires today final hours hurry",
    "innocent victims desperate situation no one else will help",
    "government approved certified charity zero admin fees",
    "claim your reward prize pending you have won act now",
    "account suspended verify immediately urgent action required",
    "emergency relief fund send crypto bitcoin wallet address",
    "millions suffering only you can help donate immediately",
    "time is running out before it is too late send money",
    "we promise full transparency trust us guaranteed results",
    "legal action penalty arrest if you do not act now",
]

LEGIT_TEXTS = [
    "we provide humanitarian aid to communities in need worldwide",
    "our annual report shows how donations are allocated transparently",
    "volunteer opportunities available in your local community",
    "read about our impact stories and ongoing development programs",
    "donate securely through our official payment portal",
    "we are registered with the charity commission since 1990",
    "our team of professionals works in over 50 countries",
    "financial statements are publicly available on our website",
    "join our newsletter to stay updated on our latest programs",
    "we partner with governments and local organisations globally",
    "tax deductible donations accepted through official channels",
    "our board of trustees oversees all financial decisions",
    "learn more about our mission vision and values",
    "contact us through our official channels for more information",
    "we have been serving communities for over 30 years",
]

texts = SCAM_TEXTS + LEGIT_TEXTS
labels = ['scam'] * len(SCAM_TEXTS) + ['legit'] * len(LEGIT_TEXTS)

pipeline = Pipeline([
    ('tfidf', TfidfVectorizer(
        stop_words='english',
        ngram_range=(1, 2),
        max_features=500
    )),
    ('clf', LogisticRegression(random_state=42))
])

pipeline.fit(texts, labels)

model_path = os.path.join(os.path.dirname(__file__), 'urgency_model.pkl')
joblib.dump(pipeline, model_path)
print(f"Model trained and saved to {model_path}")