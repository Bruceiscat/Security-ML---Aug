from sklearn.model_selection import train_test_split
import pandas as pd
from imblearn.pipeline import Pipeline
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OrdinalEncoder, StandardScaler
from sklearn.ensemble import RandomForestClassifier
from imblearn.over_sampling import SMOTE
from sklearn.metrics import classification_report

# Mapped Attacks into 5 Categories
columns = [
    'duration', 'protocol_type', 'service', 'flag', 'src_bytes',
    'dst_bytes', 'land', 'wrong_fragment', 'urgent', 'hot',
    'num_failed_logins', 'logged_in', 'num_compromised', 'root_shell',
    'su_attempted', 'num_root', 'num_file_creations', 'num_shells',
    'num_access_files', 'num_outbound_cmds', 'is_host_login',
    'is_guest_login', 'count', 'srv_count', 'serror_rate',
    'srv_serror_rate', 'rerror_rate', 'srv_rerror_rate', 'same_srv_rate',
    'diff_srv_rate', 'srv_diff_host_rate', 'dst_host_count',
    'dst_host_srv_count', 'dst_host_same_srv_rate', 'dst_host_diff_srv_rate',
    'dst_host_same_src_port_rate', 'dst_host_srv_diff_host_rate',
    'dst_host_serror_rate', 'dst_host_srv_serror_rate', 'dst_host_rerror_rate',
    'dst_host_srv_rerror_rate', 'label', 'difficulty'
]

train = pd.read_csv('Data/KDDTrain+.txt', names=columns)
test = pd.read_csv('Data/KDDTest+.txt', names=columns)
print(train.shape)

print(train['label'].value_counts())
attack_map = {
    'normal': 'normal',
    # DoS
    'neptune': 'DoS', 'back': 'DoS', 'land': 'DoS', 'pod': 'DoS',
    'smurf': 'DoS', 'teardrop': 'DoS',
    # Probe
    'ipsweep': 'Probe', 'nmap': 'Probe', 'portsweep': 'Probe', 'satan': 'Probe',
    # R2L
    'ftp_write': 'R2L', 'guess_passwd': 'R2L', 'imap': 'R2L', 'multihop': 'R2L',
    'phf': 'R2L', 'spy': 'R2L', 'warezclient': 'R2L', 'warezmaster': 'R2L',
    # U2R
    'buffer_overflow': 'U2R', 'loadmodule': 'U2R', 'perl': 'U2R', 'rootkit': 'U2R'
}

train['attack_category'] = train['label'].map(attack_map)
test['attack_category'] = test['label'].map(attack_map)
print(train['attack_category'].value_counts())
#Train/Split and applied Stratified so it guarantees the same class % in train and test
X = train.drop(['label','difficulty','attack_category'],axis=1)
y = train["attack_category"]
X_train,X_test,y_train,y_test = train_test_split(X,y,test_size=0.2,random_state = 42,stratify=y)
#Pipeline
cat_cols = ["protocol_type","service","flag"]
num_cols =[col for col in X_train.columns if col not in cat_cols]

oe = OrdinalEncoder()
scale = StandardScaler()
ct = ColumnTransformer([
    ("Ordinal Encoder",oe,cat_cols),("Scaling",scale,num_cols)
])
#Smote to deal with imbalance and low data counts
sm = SMOTE(random_state=42)
model = RandomForestClassifier(random_state=42)
pipeline= Pipeline([
    ('Column Transform', ct),
    ('Smote',sm),
    ('Random Forest',model),
])

#Evaluate
pipeline.fit(X_train,y_train)
predictions = pipeline.predict(X_test)
print(classification_report(y_test,predictions))

