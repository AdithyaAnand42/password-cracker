# Password Cracker

A multithreaded password cracker built in Python that supports dictionary and brute force attacks against MD5, SHA1, and SHA256 hashes.

## Features
- Dictionary attack using wordlists (e.g. rockyou.txt)
- Brute force attack with configurable charsets and length
- Supports MD5, SHA1, and SHA256
- Multithreaded for high-speed cracking
- Real-time speed and attempt statistics

## Usage
```
python3 password_cracker.py -H <hash> -t <hashtype> -m <mode> [options]
```

## Examples
```
# Dictionary attack
python3 password_cracker.py -H 5f4dcc3b5aa765d61d8327deb882cf99 -t md5 -m dictionary -w rockyou.txt

# Brute force attack
python3 password_cracker.py -H 5f4dcc3b5aa765d61d8327deb882cf99 -t md5 -m brute -l 4
```

## Disclaimer
For educational purposes only. Only use on hashes you own or have permission to crack.
