# Chronosynaptic Intelligence for Real-Time Cyber Threat Propagation Analysis

### AI-Powered Cyber Threat Detection and Attack Chain Analysis

🔗 **Live Dashboard:** https://tharangini2005.github.io/Chronosynaptic-Cyber-Threat-Intelligence/

> Note: the live link hosts the interactive **dashboard** (frontend). The Python ML pipeline and FastAPI backend run locally.

## Overview

Chronosynaptic Intelligence is a machine learning-based cybersecurity project designed to identify suspicious network activities, detect potential cyber threats, and support the analysis of multi-stage attack patterns.

The system uses machine learning techniques to analyze network traffic and classify malicious activities. It aims to improve threat visibility by connecting suspicious events and investigating how cyberattacks may propagate across systems.

The project combines machine learning-based threat detection with network traffic analysis using Zeek.

## Problem Statement

Traditional cybersecurity solutions often focus on detecting individual malicious activities. However, sophisticated cyberattacks may involve multiple stages, making it difficult to understand the complete attack progression.

This project explores an intelligent approach to detecting malicious network traffic and analyzing related attack activities to support better cybersecurity monitoring.

## Key Features

- Machine Learning-based network threat detection.
- Multi-class classification of malicious network traffic.
- Random Forest-based threat classification.
- Network traffic analysis using Zeek.
- CICIDS2017 dataset-based model training and evaluation.
- Prediction of suspicious network activities.
- Foundation for multi-stage attack chain reconstruction.
- Performance evaluation using precision, recall, and F1-score.

## Technologies Used

- **Programming Language:** Python
- **Machine Learning:** Scikit-learn
- **Algorithm:** Random Forest Classifier
- **Dataset:** CICIDS2017
- **Network Security Analysis:** Zeek
- **Data Processing:** Pandas, NumPy
- **Visualization:** Matplotlib, Seaborn
- **Development Environment:** Windows, WSL2, Ubuntu

## Dataset

The project uses the CICIDS2017 dataset, which contains labeled network traffic representing both benign and malicious activities.

The model processes network traffic features and classifies them into multiple categories, including:

- BENIGN
- DDoS
- DoS Hulk
- DoS GoldenEye
- DoS Slowhttptest
- PortScan
- Bot
- FTP-Patator
- SSH-Patator
- Web Attack - Brute Force
- Web Attack - XSS
- DoS slowloris

## Model Performance

The Random Forest model was trained and evaluated using the prepared CICIDS2017 dataset.

| Evaluation Metric | Result |
|---|---:|
| Accuracy | 99.68% |
| Macro Precision | 92.89% |
| Macro Recall | 92.58% |
| Macro F1-Score | 92.66% |
| Training Samples | 339,850 |
| Testing Samples | 84,963 |
| Input Features | 62 |

These results represent the current model's evaluation on the prepared test split. Performance on unseen real-world network traffic may differ.

## Project Workflow

1. Collect network traffic data.
2. Extract and preprocess network features.
3. Clean the dataset and handle unnecessary features.
4. Train the Random Forest classification model.
5. Evaluate model performance.
6. Analyze network traffic using Zeek.
7. Predict suspicious network activities.
8. Develop further capabilities for attack propagation analysis.

## Project Structure

```text
Chronosynaptic-Cyber-Threat-Intelligence/
│
├── dashboard/
├── dataset/
├── logs/
├── models/
├── src/
├── tests/
├── README.md
├── requirements.txt
└── .gitignore
```

## Installation and Execution

### 1. Clone the repository

```bash
git clone https://github.com/tharangini2005/Chronosynaptic-Cyber-Threat-Intelligence.git
```

### 2. Navigate to the project

```bash
cd Chronosynaptic-Cyber-Threat-Intelligence
```

### 3. Create a virtual environment

```bash
python -m venv venv
```

### 4. Activate the environment

Windows:

```bash
venv\Scripts\activate
```

Linux / WSL:

```bash
source venv/bin/activate
```

### 5. Install dependencies

```bash
pip install -r requirements.txt
```

### 6. Run the project

Refer to the individual scripts and execution instructions in the `src/` directory.

## Future Enhancements

- Advanced multi-stage attack chain reconstruction.
- Real-time network monitoring and threat alerts.
- Interactive cybersecurity monitoring dashboard.
- Threat correlation and attack propagation visualization.
- Improved detection of previously unseen attack patterns.

## Research Objective

The primary objective is to explore how machine learning and network analysis can work together to identify malicious activities and provide better visibility into cyber threat propagation.

## Author

**Tharangini Bellapukonda**

Computer Science and Engineering(Cyber Security)

GitHub: https://github.com/tharangini2005

---

*An ongoing project exploring the intersection of Artificial Intelligence, Machine Learning, and Cybersecurity.*
