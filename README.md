# Network Intrusion Detection

A machine learning-based network intrusion detection system using the NSL-KDD dataset to classify network traffic into normal and attack categories.

## Problem

Network intrusion detection systems need to automatically identify malicious activity in network traffic. Traditional signature-based methods struggle with new attack variants and generate high false-positive rates. This project uses machine learning to classify network connections as either normal traffic or one of four attack types (DoS, Probe, R2L, U2R) by learning patterns from labeled examples, enabling automated detection of both known and previously unseen attack patterns with high accuracy.

## Dataset

The NSL-KDD dataset is an improved version of the KDD Cup 1999 dataset, designed for evaluating intrusion detection systems. The training set contains **125,973 network connection records**, each with 41 features describing connection characteristics like duration, protocol type, service, bytes transferred, and error rates.

**The 5 classes are:**
- **Normal** (67,343 records): Legitimate network traffic
- **DoS** (45,927 records): Denial of Service attacks that overwhelm systems with traffic (neptune, smurf, back, pod, teardrop, land)
- **Probe** (11,656 records): Surveillance attacks that scan networks for vulnerabilities (satan, ipsweep, nmap, portsweep)
- **R2L** (995 records): Remote to Local attacks that gain unauthorized local access from a remote machine (warezclient, guess_passwd, warezmaster, imap, ftp_write, multihop, phf, spy)
- **U2R** (52 records): User to Root attacks that escalate privileges from normal user to root (buffer_overflow, loadmodule, rootkit, perl)

## Approach

**SMOTE (Synthetic Minority Over-sampling)**: The dataset is heavily imbalanced with only 52 U2R and 995 R2L samples compared to 67,343 normal samples. SMOTE generates synthetic examples of minority classes by interpolating between existing samples, preventing the model from simply predicting the majority class.

**Ordinal Encoder**: Three categorical features (protocol_type, service, flag) are converted to numerical values. Ordinal encoding is used instead of one-hot encoding to reduce dimensionality while preserving the information.

**Standard Scaler**: Numerical features have vastly different ranges (e.g., duration vs. byte counts). Scaling ensures all features contribute equally to the Random Forest's distance calculations and split decisions.

**Random Forest**: An ensemble of decision trees that votes on the final classification. This handles the complex, non-linear relationships in network traffic data and is robust to overfitting, making it well-suited for the high-dimensional feature space.

**Pipeline**: Encapsulates all preprocessing and modeling steps into a single workflow, ensuring consistent transformations between training and testing and preventing data leakage.

**Stratified Split**: The 80/20 train-validation split maintains the same class proportions in both sets, ensuring the validation set accurately represents the full data distribution despite the severe class imbalance.

## Results

The model achieves near-perfect performance on most categories:

| Category | Precision | Recall | F1-Score | Test Samples |
|----------|-----------|--------|----------|--------------|
| DoS      | 1.00      | 1.00   | 1.00     | 9,186        |
| Probe    | 1.00      | 1.00   | 1.00     | 2,331        |
| R2L      | 0.97      | 0.97   | 0.97     | 199          |
| normal   | 1.00      | 1.00   | 1.00     | 13,469       |
| U2R      | 0.80      | 0.80   | 0.80     | 10           |

**Overall Accuracy: 100% (weighted)**

**Limitations**: The U2R category shows notably lower performance (80% precision/recall) due to having only 52 training samples and 10 test samples. With such limited data, the model struggles to learn the full range of privilege escalation patterns. This is an inherent limitation of the dataset, and real-world deployment would require additional U2R training data or alternative detection methods for this attack type.

## How to Run

**Dependencies:**
```bash
pip install pandas numpy scikit-learn imbalanced-learn
```

**Data Setup:**
Place the following files in the `Data/` directory:
- `KDDTrain+.txt`
- `KDDTest+.txt`

**Run the script:**
```bash
python Main.py
```

The script will output:
1. Dataset shape and class distribution
2. Classification report with precision, recall, and F1-scores for each category