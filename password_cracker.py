"""
Password Cracker
Supports dictionary and brute force attacks against MD5, SHA1, and SHA256 hashes.
"""
# To run: python3 ~/Downloads/password_cracker.py -H <hash> -t <hashtype> -m dictionary -w /usr/share/dict/rockyou.txt
import hashlib
import argparse
import itertools
import string
import threading
import time
import sys

found = threading.Event()
result = {"password": None}
lock = threading.Lock()
stats = {"attempts": 0, "start_time": 0}

def hash_word(word: str, hash_type: str) -> str:
    h = hashlib.new(hash_type)
    h.update(word.encode("utf-8", errors="ignore"))
    return h.hexdigest()

def print_stats():
    while not found.is_set():
        time.sleep(1)
        elapsed = time.time() - stats["start_time"]
        rate = stats["attempts"] / elapsed if elapsed > 0 else 0
        sys.stdout.write(f"\r[*] Attempts: {stats['attempts']:,} | Speed: {rate:,.0f} h/s | Elapsed: {elapsed:.1f}s   ")
        sys.stdout.flush()

def dictionary_attack(target_hash, hash_type, wordlist_path, num_threads):
    print(f"[*] Starting dictionary attack...")
    stats_thread = threading.Thread(target=print_stats, daemon=True)
    stats_thread.start()
    try:
        with open(wordlist_path, "r", errors="ignore") as f:
            for line in f:
                if found.is_set():
                    break
                word = line.strip()
                if not word:
                    continue
                if hash_word(word, hash_type) == target_hash.lower():
                    result["password"] = word
                    found.set()
                    break
                with lock:
                    stats["attempts"] += 1
    except FileNotFoundError:
        print(f"\n[!] Wordlist not found: {wordlist_path}")
        found.set()

def brute_force_worker(candidates, target_hash, hash_type):
    for candidate in candidates:
        if found.is_set():
            break
        if hash_word(candidate, hash_type) == target_hash.lower():
            with lock:
                result["password"] = candidate
            found.set()
            break
        with lock:
            stats["attempts"] += 1

def brute_force_attack(target_hash, hash_type, charset, max_length, num_threads):
    print(f"[*] Starting brute force attack | Charset size: {len(charset)} | Max length: {max_length} | Threads: {num_threads}")
    stats_thread = threading.Thread(target=print_stats, daemon=True)
    stats_thread.start()
    for length in range(1, max_length + 1):
        if found.is_set():
            break
        print(f"\n[*] Trying length {length}...")
        combos = list(itertools.product(charset, repeat=length))
        candidates = ["".join(c) for c in combos]
        chunk_size = max(1, len(candidates) // num_threads)
        threads = []
        for i in range(0, len(candidates), chunk_size):
            chunk = candidates[i:i + chunk_size]
            t = threading.Thread(target=brute_force_worker, args=(chunk, target_hash, hash_type), daemon=True)
            t.start()
            threads.append(t)
        for t in threads:
            t.join()

CHARSETS = {
    "lowercase": string.ascii_lowercase,
    "uppercase": string.ascii_uppercase,
    "digits": string.digits,
    "letters": string.ascii_letters,
    "all": string.ascii_letters + string.digits + string.punctuation,
}

def main():
    parser = argparse.ArgumentParser(description="Password Cracker — Dictionary & Brute Force | MD5 / SHA1 / SHA256")
    parser.add_argument("-H", "--hash", required=True)
    parser.add_argument("-t", "--type", required=True, choices=["md5", "sha1", "sha256"])
    parser.add_argument("-m", "--mode", required=True, choices=["dictionary", "brute"])
    parser.add_argument("-w", "--wordlist", default="rockyou.txt")
    parser.add_argument("-c", "--charset", default="lowercase", choices=["lowercase", "uppercase", "digits", "letters", "all"])
    parser.add_argument("-l", "--length", type=int, default=4)
    parser.add_argument("-T", "--threads", type=int, default=8)
    args = parser.parse_args()

    print("=" * 55)
    print("          Python Password Cracker")
    print("=" * 55)
    print(f"  Hash      : {args.hash}")
    print(f"  Hash Type : {args.type.upper()}")
    print(f"  Mode      : {args.mode.capitalize()}")
    print("=" * 55)

    stats["start_time"] = time.time()

    if args.mode == "dictionary":
        dictionary_attack(args.hash, args.type, args.wordlist, args.threads)
    else:
        brute_force_attack(args.hash, args.type, CHARSETS[args.charset], args.length, args.threads)

    elapsed = time.time() - stats["start_time"]
    found.set()
    print()

    if result["password"]:
        print(f"\n[+] PASSWORD FOUND: {result['password']}")
        print(f"[+] Attempts: {stats['attempts']:,} | Time: {elapsed:.2f}s")
    else:
        print(f"\n[-] Password not found.")
        print(f"[-] Attempts: {stats['attempts']:,} | Time: {elapsed:.2f}s")

if __name__ == "__main__":
    main()