"""
PassAudit — Password Strength Analyzer & Breach Checker

Evaluates password security through entropy calculation, pattern detection,
and optional Have I Been Pwned (HIBP) breach database lookups using the
k-anonymity API model (your password never leaves your machine).

Usage:
    python passaudit.py                          # Interactive mode
    python passaudit.py --check "MyP@ssw0rd"     # Single password check
    python passaudit.py --file passwords.txt     # Audit a list
    python passaudit.py --generate 20            # Generate a strong password

Author: Faruk Cehajic (mrceha)
License: MIT
"""

from __future__ import annotations

import argparse
import hashlib
import math
import re
import secrets
import string
import sys
import urllib.request
import urllib.error
from dataclasses import dataclass
from typing import Optional


VERSION = "1.1.0"

# -- Weakness Patterns --------------------------------------------------------

# Keyboard sequences that indicate lazy patterns
KEYBOARD_SEQUENCES = [
    "qwerty", "qwertz", "asdfgh", "zxcvbn", "qazwsx",
    "123456", "234567", "345678", "456789", "567890",
    "abcdef", "bcdefg", "cdefgh",
]

# Year-like patterns (1950-2030) commonly appended to passwords
YEAR_PATTERN = re.compile(r"(19[5-9]\d|20[0-3]\d)")

# Repeated character sequences (aaa, 111, etc.)
REPEAT_PATTERN = re.compile(r"(.)\1{2,}")

# Common substitutions that don't meaningfully increase entropy
LEET_MAP = str.maketrans("@$!013457", "aslioeest")

# Common weak passwords and fragments — sourced from public breach data
COMMON_FRAGMENTS = {
    "password", "passwd", "admin", "root", "login",
    "welcome", "monkey", "dragon", "master", "qwerty",
    "letmein", "football", "baseball", "shadow", "sunshine",
    "trustno", "iloveyou", "princess", "access", "flower",
    "hello", "charlie", "donald", "loveme", "soccer",
    "thomas", "summer", "killer", "george", "whatever",
}


# -- Data Structures ----------------------------------------------------------

@dataclass
class PasswordAnalysis:
    """Complete analysis result for a single password."""
    length: int
    entropy: float
    score: int            # 0–100
    rating: str           # "Critical", "Weak", "Fair", "Strong", "Excellent"
    has_upper: bool
    has_lower: bool
    has_digit: bool
    has_special: bool
    charset_size: int
    weaknesses: list[str]
    breach_count: Optional[int] = None  # None if not checked


# -- Entropy Calculation ------------------------------------------------------

def compute_charset_size(password: str) -> int:
    """
    Determine the effective character pool size based on which
    character classes are present in the password.
    """
    size = 0
    if re.search(r"[a-z]", password):
        size += 26
    if re.search(r"[A-Z]", password):
        size += 26
    if re.search(r"[0-9]", password):
        size += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        # Count distinct special characters to avoid overestimation
        size += 33  # Standard printable specials
    return max(size, 1)


def compute_entropy(password: str) -> float:
    """
    Calculate Shannon entropy in bits.

    This gives the theoretical maximum entropy assuming uniform random
    selection from the detected character pool. Real-world entropy is
    lower when patterns are present — the weakness detector handles that.
    """
    charset_size = compute_charset_size(password)
    if charset_size <= 1 or len(password) == 0:
        return 0.0
    return len(password) * math.log2(charset_size)


# -- Pattern Detection --------------------------------------------------------

def detect_weaknesses(password: str) -> list[str]:
    """
    Scan the password for structural weaknesses that reduce effective
    entropy below the theoretical maximum.

    Returns a list of human-readable weakness descriptions.
    """
    weaknesses = []
    lower = password.lower()

    # Length check
    if len(password) < 8:
        weaknesses.append("Too short (minimum 8 characters recommended)")
    elif len(password) < 12:
        weaknesses.append("Short length (12+ characters recommended)")

    # Character class diversity
    classes_present = sum([
        bool(re.search(r"[a-z]", password)),
        bool(re.search(r"[A-Z]", password)),
        bool(re.search(r"[0-9]", password)),
        bool(re.search(r"[^a-zA-Z0-9]", password)),
    ])
    if classes_present < 3:
        weaknesses.append(f"Low character diversity ({classes_present}/4 classes)")

    # Keyboard sequences
    for seq in KEYBOARD_SEQUENCES:
        if seq in lower or seq[::-1] in lower:
            weaknesses.append(f"Contains keyboard sequence: '{seq}'")
            break

    # Year patterns
    if YEAR_PATTERN.search(password):
        weaknesses.append("Contains a year pattern (commonly guessed)")

    # Repeated characters
    match = REPEAT_PATTERN.search(password)
    if match:
        weaknesses.append(f"Repeated character sequence: '{match.group()}'")

    # Common fragments (after de-leeting)
    deleeted = lower.translate(LEET_MAP)
    for fragment in COMMON_FRAGMENTS:
        if fragment in deleeted:
            weaknesses.append(f"Contains common word: '{fragment}'")
            break

    # All same case
    if password.isalpha() and (password.isupper() or password.islower()):
        weaknesses.append("Single letter case used")

    # Purely numeric
    if password.isdigit():
        weaknesses.append("Purely numeric — trivial to brute-force")

    return weaknesses


# -- Scoring ------------------------------------------------------------------

def compute_score(entropy: float, weaknesses: list[str], length: int) -> tuple[int, str]:
    """
    Compute a 0–100 strength score from entropy and detected weaknesses.

    Returns (score, rating_label).
    """
    # Base score from entropy (0-100 scale, 128 bits = max)
    base = min(100, int((entropy / 128) * 100))

    # Penalty per weakness (diminishing — first weaknesses hurt more)
    penalty = 0
    for i, _ in enumerate(weaknesses):
        penalty += max(5, 15 - (i * 3))

    score = max(0, min(100, base - penalty))

    # Length floor — short passwords can never score above a threshold
    if length < 8:
        score = min(score, 20)
    elif length < 10:
        score = min(score, 50)

    # Rating label
    if score >= 80:
        rating = "Excellent"
    elif score >= 60:
        rating = "Strong"
    elif score >= 40:
        rating = "Fair"
    elif score >= 20:
        rating = "Weak"
    else:
        rating = "Critical"

    return score, rating


# -- HIBP Breach Check --------------------------------------------------------

def check_breach(password: str) -> Optional[int]:
    """
    Check if a password has appeared in known data breaches using the
    Have I Been Pwned k-anonymity API.

    Only the first 5 characters of the SHA-1 hash are sent to the API.
    The full hash never leaves this machine.

    Returns:
        Number of times the password was found in breaches, or None
        if the API is unreachable.
    """
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]

    url = f"https://api.pwnedpasswords.com/range/{prefix}"

    try:
        req = urllib.request.Request(url, headers={"User-Agent": "PassAudit/1.1"})
        with urllib.request.urlopen(req, timeout=5) as response:
            body = response.read().decode("utf-8")
    except (urllib.error.URLError, OSError):
        return None

    for line in body.splitlines():
        hash_suffix, _, count = line.partition(":")
        if hash_suffix.strip() == suffix:
            return int(count.strip())

    return 0


# -- Analysis Engine ----------------------------------------------------------

def analyze_password(
    password: str,
    check_breaches: bool = False,
) -> PasswordAnalysis:
    """
    Run the full analysis pipeline on a password.

    Args:
        password: The password string to analyze.
        check_breaches: Whether to query the HIBP API.

    Returns:
        Complete PasswordAnalysis result.
    """
    entropy = compute_entropy(password)
    weaknesses = detect_weaknesses(password)
    charset_size = compute_charset_size(password)
    score, rating = compute_score(entropy, weaknesses, len(password))

    breach_count = None
    if check_breaches:
        breach_count = check_breach(password)
        if breach_count and breach_count > 0:
            weaknesses.insert(0, f"Found in {breach_count:,} data breach(es)")
            # Breach presence is a hard penalty
            score = min(score, 15)
            rating = "Critical"

    return PasswordAnalysis(
        length=len(password),
        entropy=round(entropy, 2),
        score=score,
        rating=rating,
        has_upper=bool(re.search(r"[A-Z]", password)),
        has_lower=bool(re.search(r"[a-z]", password)),
        has_digit=bool(re.search(r"[0-9]", password)),
        has_special=bool(re.search(r"[^a-zA-Z0-9]", password)),
        charset_size=charset_size,
        weaknesses=weaknesses,
        breach_count=breach_count,
    )


# -- Password Generator -------------------------------------------------------

def generate_password(length: int = 16) -> str:
    """
    Generate a cryptographically random password using secrets module.

    Guarantees at least one character from each class (upper, lower,
    digit, special) and avoids visually ambiguous characters.
    """
    if length < 8:
        length = 8

    # Exclude ambiguous characters: 0/O, 1/l/I
    upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    lower = "abcdefghjkmnpqrstuvwxyz"
    digits = "23456789"
    special = "!@#$%^&*-_=+"

    # Guarantee one from each class
    required = [
        secrets.choice(upper),
        secrets.choice(lower),
        secrets.choice(digits),
        secrets.choice(special),
    ]

    pool = upper + lower + digits + special
    remaining = [secrets.choice(pool) for _ in range(length - len(required))]

    # Combine and shuffle using Fisher-Yates via secrets
    password_chars = required + remaining
    # secrets doesn't have shuffle, so we use a sort with random keys
    password_chars.sort(key=lambda _: secrets.randbelow(1000000))

    return "".join(password_chars)


# -- Display ------------------------------------------------------------------

def _color(text: str, code: int) -> str:
    if not sys.stdout.isatty():
        return text
    return f"\033[{code}m{text}\033[0m"


RATING_COLORS = {
    "Critical": 31,   # Red
    "Weak": 33,       # Yellow
    "Fair": 33,        # Yellow
    "Strong": 32,      # Green
    "Excellent": 36,   # Cyan
}


def print_analysis(analysis: PasswordAnalysis, mask_password: bool = True) -> None:
    """Display a formatted analysis report."""
    color = RATING_COLORS.get(analysis.rating, 37)

    print(f"\n{'─' * 50}")
    print(f"  Score:    {_color(f'{analysis.score}/100 ({analysis.rating})', color)}")
    print(f"  Length:   {analysis.length} characters")
    print(f"  Entropy:  {analysis.entropy} bits")
    print(f"  Charset:  {analysis.charset_size} symbols")

    # Character class indicators
    classes = []
    classes.append(_color("A-Z", 32) if analysis.has_upper else _color("A-Z", 90))
    classes.append(_color("a-z", 32) if analysis.has_lower else _color("a-z", 90))
    classes.append(_color("0-9", 32) if analysis.has_digit else _color("0-9", 90))
    classes.append(_color("!@#", 32) if analysis.has_special else _color("!@#", 90))
    print(f"  Classes:  {' '.join(classes)}")

    if analysis.breach_count is not None:
        if analysis.breach_count == 0:
            print(f"  Breaches: {_color('Not found in any known breaches', 32)}")
        else:
            print(f"  Breaches: {_color(f'EXPOSED in {analysis.breach_count:,} breach(es)!', 31)}")

    if analysis.weaknesses:
        print(f"\n  Weaknesses:")
        for w in analysis.weaknesses:
            print(f"    ⚠ {w}")

    print(f"{'─' * 50}\n")


# -- CLI Interface ------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="passaudit",
        description="Password strength analyzer with breach detection.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  passaudit                          # Interactive mode\n"
            '  passaudit --check "MyP@ssw0rd"     # Analyze specific password\n'
            "  passaudit --file passwords.txt     # Audit a file of passwords\n"
            "  passaudit --generate 24            # Generate strong password\n"
            "  passaudit --check P@ss --breach    # Include breach lookup"
        ),
    )
    parser.add_argument(
        "--check", metavar="PASSWORD",
        help="Password to analyze.",
    )
    parser.add_argument(
        "--file", metavar="PATH",
        help="File containing one password per line to audit.",
    )
    parser.add_argument(
        "--generate", type=int, nargs="?", const=16, metavar="LENGTH",
        help="Generate a random password (default length: 16).",
    )
    parser.add_argument(
        "--breach", action="store_true",
        help="Check passwords against the HIBP breach database.",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {VERSION}",
    )
    return parser


def interactive_mode(check_breaches: bool = False) -> int:
    """Run the analyzer in interactive prompt mode."""
    print(f"\n{'─' * 50}")
    print("  PassAudit — Interactive Mode")
    print("  Type a password to analyze, or 'quit' to exit.")
    if check_breaches:
        print("  Breach checking: enabled")
    print(f"{'─' * 50}\n")

    while True:
        try:
            password = input("  Password: ")
        except (EOFError, KeyboardInterrupt):
            print("\n")
            break

        if password.lower() in ("quit", "exit", "q"):
            break

        if not password:
            continue

        analysis = analyze_password(password, check_breaches)
        print_analysis(analysis)

    return 0


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    # Generate mode
    if args.generate is not None:
        password = generate_password(args.generate)
        print(f"\n  Generated ({args.generate} chars): {_color(password, 36)}")
        analysis = analyze_password(password, args.breach)
        print_analysis(analysis)
        return 0

    # File audit mode
    if args.file:
        try:
            with open(args.file, "r", encoding="utf-8") as fh:
                passwords = [line.strip() for line in fh if line.strip()]
        except FileNotFoundError:
            print(f"Error: File not found: {args.file}", file=sys.stderr)
            return 1

        weak_count = 0
        for i, pwd in enumerate(passwords, 1):
            analysis = analyze_password(pwd, args.breach)
            masked = pwd[:2] + "*" * (len(pwd) - 2)
            status = _color(analysis.rating, RATING_COLORS.get(analysis.rating, 37))
            print(f"  [{i:>4}] {masked:<20} {analysis.score:>3}/100  {status}")
            if analysis.score < 40:
                weak_count += 1

        print(f"\n  Audited: {len(passwords)} | Weak: {weak_count} | "
              f"Strong: {len(passwords) - weak_count}\n")
        return 0 if weak_count == 0 else 2

    # Single check mode
    if args.check:
        analysis = analyze_password(args.check, args.breach)
        print_analysis(analysis)
        return 0 if analysis.score >= 40 else 2

    # Default: interactive mode
    return interactive_mode(args.breach)


if __name__ == "__main__":
    raise SystemExit(main())
