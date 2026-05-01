import re
import os
import time
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes

# TASK 1
def tokenize_infix(infix_str):
    tokens = re.findall(r'[A-Za-z0-9]+|[()~&|^>=]', infix_str.replace(" ", ""))
    return tokens

def Infix2Postfix(Infix):
    precedence = {'~': 4, '&': 3, '|': 3, '^': 3, '>': 2, '=': 1, '(': 0}
    tokens = tokenize_infix(Infix)
    postfix = []
    stack = []

    for token in tokens:
        if token.isalnum():  
            postfix.append(token)
        elif token == '(':
            stack.append(token)
        elif token == ')':
            top_token = stack.pop()
            while top_token != '(':
                postfix.append(top_token)
                top_token = stack.pop()
        else:
            while stack and precedence.get(stack[-1], 0) >= precedence.get(token, 0):
                postfix.append(stack.pop())
            stack.append(token)

    while stack:
        postfix.append(stack.pop())

    return " ".join(postfix)

def task1_runner():
    print("\n--- Running Task 1: Truth Table ---")
    testcases = [
        "R|(P&Q)",
        "~P|(Q&R)>R",
        "P|(R&Q)",
        "(P>Q)&(Q>R)",
        "(P|~Q)>~P=(P|(~Q))>~P"
    ]
    
    for tc in testcases:
        postfix = Infix2Postfix(tc)
        print(f"Infix:   {tc}\nPostfix: {postfix}\n")
    print("[Note] Need to complete Postfix2Truthtable, GetDNF, CheckEquivalence for Task 1.")


# TASK 2
def generate_dataset(filename="524H0090_524H0034_524H0128.csv"):
    if os.path.exists(filename):
        return pd.read_csv(filename)
        
    np.random.seed(42)
    n_records = 1050
    data = {
        'StudentID': [f"ST{str(i).zfill(4)}" for i in range(1, n_records + 1)],
        'StudentName': [f"Student_{i}" for i in range(1, n_records + 1)],
        'DayOfBirth': pd.date_range(start='2000-01-01', periods=n_records, freq='D').strftime('%Y-%m-%d'),
        'Math': np.random.randint(0, 11, n_records).astype(float),
        'CS': np.random.randint(0, 11, n_records).astype(float),
        'Eng': np.random.randint(0, 11, n_records).astype(float)
    }
    df = pd.DataFrame(data)

    noise_idx = np.random.choice(n_records, size=int(n_records * 0.05), replace=False)
    df.loc[noise_idx, 'Math'] = -2.0
    df.loc[noise_idx[:10], 'CS'] = np.nan

    df.to_csv(filename, index=False)
    return df

def task2_runner():
    print("\n--- Running Task 2: Quantified Reasoning ---")
    df = generate_dataset()
    
    df[['Math', 'CS', 'Eng']] = df[['Math', 'CS', 'Eng']].fillna(0)
    df['Math'] = df['Math'].apply(lambda x: 0 if x < 0 else x)
    df['CS'] = df['CS'].apply(lambda x: 0 if x < 0 else x)
    df['Eng'] = df['Eng'].apply(lambda x: 0 if x < 0 else x)

    def is_passing(row): return row['Math'] >= 5 and row['CS'] >= 5 and row['Eng'] >= 5
    def is_high_math(row): return row['Math'] >= 9
    def is_struggling(row): return row['Math'] < 6 and row['CS'] < 6
    def improved_in_cs(row): return row['CS'] > row['Math']

    print("1. Evaluating Statements (Naive Loop vs Vectorized)")
    
    start_time = time.time()
    res1_naive = all(is_passing(row) for _, row in df.iterrows())
    time1_naive = time.time() - start_time
    
    start_time = time.time()
    res1_vec = ((df['Math'] >= 5) & (df['CS'] >= 5) & (df['Eng'] >= 5)).all()
    time1_vec = time.time() - start_time

    start_time = time.time()
    res2_naive = any(is_high_math(row) for _, row in df.iterrows())
    time2_naive = time.time() - start_time
    
    start_time = time.time()
    res2_vec = (df['Math'] >= 9).any()
    time2_vec = time.time() - start_time

    print(f"S1 (All passed): {res1_vec} | Naive time: {time1_naive:.5f}s | Vec time: {time1_vec:.5f}s")
    print(f"S2 (Exists high math): {res2_vec} | Naive time: {time2_naive:.5f}s | Vec time: {time2_vec:.5f}s")

    print("\n2. Negation of Statements & English Meaning")
    print("Original: All students passed all subjects (∀x P(x))")
    print(f"Negation Evaluation: {not res1_vec}")
    print("Meaning: 'There exists at least one student who failed at least one subject.' (∃x ~P(x))")
    
    print("\nOriginal: There exists a student who scored above 9 in math (∃x P(x))")
    print(f"Negation Evaluation: {not res2_vec}")
    print("Meaning: 'No student scored above 9 in math' or 'All students scored 9 or below in math.' (∀x ~P(x))")


# TASK 3
def task3_runner():
    print("\n--- Running Task 3: RSA Cryptosystem ---")
    
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    
    messages = [
        b"Hi",
        b"Hello there",
        b"This is a short text.",
        b"Discrete Structures is a fun subject.",
        b"We are doing an assignment for TDTU university.",
        b"Cryptography is essential for secure communication.",
        b"RSA uses public and private keys to encrypt and decrypt.",
        b"Performance measurement is a key part of this specific task.",
        b"Graphing the execution time will show the performance overhead clearly.",
        b"This is the longest message in our dataset used to test the RSA algorithm implementation fully."
    ]
    
    lengths = []
    enc_times = []
    dec_times = []
    
    print("Testing 10 sample messages...")
    for i, msg in enumerate(messages):
        msg_len = len(msg)
        lengths.append(msg_len)
        
        start_enc = time.time()
        ciphertext = public_key.encrypt(
            msg,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        )
        enc_time = time.time() - start_enc
        enc_times.append(enc_time)
        
        start_dec = time.time()
        plaintext = private_key.decrypt(
            ciphertext,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        )
        dec_time = time.time() - start_dec
        dec_times.append(dec_time)
        
        assert msg == plaintext, f"Decryption failed for message {i+1}!"
        print(f"Msg {i+1} (Len {msg_len:3d}): Encrypt: {enc_time:.5f}s | Decrypt: {dec_time:.5f}s | Verified: OK")
        
    print("\nGenerating performance graph. Close the graph window to continue...")
    plt.figure(figsize=(10, 5))
    plt.plot(lengths, enc_times, marker='o', label='Encryption Time', color='blue')
    plt.plot(lengths, dec_times, marker='s', label='Decryption Time', color='red')
    plt.title('RSA Cryptosystem Performance')
    plt.xlabel('Plaintext Message Length (bytes)')
    plt.ylabel('Time Consumption (seconds)')
    plt.legend()
    plt.grid(True)
    plt.show()


# MENU
if __name__ == "__main__":
    while True:
        print("\n" + "="*40)
        print("DISCRETE STRUCTURES ASSIGNMENT")
        print("1. Task 1: Truth table")
        print("2. Task 2: Quantified Reasoning")
        print("3. Task 3: RSA cryptosystem")
        print("4. Exit")
        print("="*40)
        
        choice = input("Enter your choice (1-4): ")

        if choice == '1':
            task1_runner()
        elif choice == '2':
            task2_runner()
        elif choice == '3':
            task3_runner()
        elif choice == '4':
            print("Exiting program...")
            break
        else:
            print("Invalid choice! Please select 1-4.")
