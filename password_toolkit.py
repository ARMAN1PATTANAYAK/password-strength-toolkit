"""
Password Strength Checker & Secure Generator
Analyzes password strength, estimates entropy bits, spots common patterns,
and generates strong passwords or passphrases using Python's secrets module.
Note: Passwords are never saved or logged to disk.
"""

import getpass
import math
import secrets
import string
from typing import Dict, List

COMMON_PASSWORDS = {
    "password", "password123", "123456", "12345678", "123456789", "qwerty",
    "abc123", "letmein", "admin", "welcome", "iloveyou", "monkey", "dragon",
    "sunshine", "princess", "football", "passw0rd", "111111", "000000", "college",
}

KEYBOARD_PATTERNS = ("qwerty", "asdfgh", "zxcvbn", "1qaz2wsx", "qazwsx")

PASSPHRASE_WORDS = [
    "anchor", "apple", "breeze", "bridge", "cactus", "canyon", "cedar", "cloud",
    "cobalt", "comet", "copper", "coral", "crane", "crystal", "delta", "ember",
    "falcon", "forest", "garden", "glacier", "harbor", "horizon", "island", "jungle",
    "lantern", "lemon", "lotus", "magnet", "maple", "marble", "meadow", "meteor",
    "mirror", "nebula", "nectar", "oasis", "orbit", "otter", "paddle", "pebble",
    "phoenix", "planet", "prism", "pulse", "quartz", "radar", "ranger", "ribbon",
    "river", "rocket", "saffron", "shadow", "signal", "silver", "sparrow", "sphere",
    "spruce", "summit", "sunset", "temple", "thunder", "timber", "topaz", "tulip",
    "tunnel", "valley", "velvet", "voyage", "willow", "window", "winter", "zephyr",
]

SYMBOL_POOL = "!@#$%^&*()-_=+[]{}?"


def estimate_entropy(password: str) -> float:
    """Estimate character-pool entropy in bits for a given password."""
    if not password:
        return 0.0
    pool = 0
    if any(ch.islower() for ch in password):
        pool += 26
    if any(ch.isupper() for ch in password):
        pool += 26
    if any(ch.isdigit() for ch in password):
        pool += 10
    if any(not ch.isalnum() for ch in password):
        pool += len(SYMBOL_POOL)
    if pool == 0:
        return 0.0
    return round(len(password) * math.log2(pool), 2)


def has_repeated_run(password: str, run_length: int = 3) -> bool:
    """Return True if the same character repeats run_length times in a row."""
    count = 1
    for i in range(1, len(password)):
        if password[i] == password[i - 1]:
            count += 1
            if count >= run_length:
                return True
        else:
            count = 1
    return False


def has_sequential_run(password: str, run_length: int = 4) -> bool:
    """Detect simple ascending or descending alphanumeric runs like 1234 or abcd."""
    lower = password.lower()
    if len(lower) < run_length:
        return False
    for i in range(len(lower) - run_length + 1):
        chunk = lower[i : i + run_length]
        if not chunk.isalnum():
            continue
        diffs = [ord(chunk[j + 1]) - ord(chunk[j]) for j in range(run_length - 1)]
        if all(d == 1 for d in diffs) or all(d == -1 for d in diffs):
            return True
    return False


def evaluate_password(password: str) -> Dict:
    """Analyze a password and return score (0-100), rating, entropy, and feedback."""
    feedback: List[str] = []
    if not password:
        return {
            "score": 0,
            "rating": "Very Weak",
            "entropy_bits": 0.0,
            "feedback": ["Password cannot be empty."],
        }

    length = len(password)
    has_lower = any(ch.islower() for ch in password)
    has_upper = any(ch.isupper() for ch in password)
    has_digit = any(ch.isdigit() for ch in password)
    has_symbol = any(not ch.isalnum() for ch in password)

    score = 0
    # Length score (up to 40 pts)
    if length >= 16:
        score += 40
    elif length >= 12:
        score += 32
    elif length >= 10:
        score += 24
    elif length >= 8:
        score += 16
    else:
        score += max(length * 1.5, 0)
        feedback.append("Use at least 12 characters.")

    # Variety score (up to 40 pts)
    variety_count = sum([has_lower, has_upper, has_digit, has_symbol])
    score += variety_count * 10
    if not has_lower:
        feedback.append("Add lowercase letters.")
    if not has_upper:
        feedback.append("Add uppercase letters.")
    if not has_digit:
        feedback.append("Add digits (0-9).")
    if not has_symbol:
        feedback.append("Add symbols (e.g. !@#$%).")

    # Uniqueness bonus (up to 20 pts)
    unique_ratio = len(set(password)) / length
    score += round(unique_ratio * 20)

    # Penalties for predictable patterns
    lower = password.lower()
    if lower in COMMON_PASSWORDS:
        score -= 50
        feedback.append("This is a very common password — avoid it completely.")
    if has_repeated_run(password):
        score -= 15
        feedback.append("Avoid repeating the same character 3+ times in a row.")
    if has_sequential_run(password):
        score -= 15
        feedback.append("Avoid sequential patterns like '1234' or 'abcd'.")
    if any(pattern in lower for pattern in KEYBOARD_PATTERNS):
        score -= 20
        feedback.append("Avoid common keyboard patterns like 'qwerty'.")

    score = max(0, min(100, int(round(score))))
    if score >= 85:
        rating = "Very Strong"
    elif score >= 68:
        rating = "Strong"
    elif score >= 50:
        rating = "Fair"
    elif score >= 28:
        rating = "Weak"
    else:
        rating = "Very Weak"

    if not feedback:
        feedback.append("Great password! Avoid reusing it across different sites.")

    return {
        "score": score,
        "rating": rating,
        "entropy_bits": estimate_entropy(password),
        "feedback": feedback,
    }


def generate_password(
    length: int = 16,
    use_upper: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
) -> str:
    """Generate a cryptographically strong random password."""
    if length < 8 or length > 128:
        raise ValueError("Password length must be between 8 and 128.")

    pools = [string.ascii_lowercase]
    if use_upper:
        pools.append(string.ascii_uppercase)
    if use_digits:
        pools.append(string.digits)
    if use_symbols:
        pools.append(SYMBOL_POOL)

    chars = [secrets.choice(pool) for pool in pools]
    all_chars = "".join(pools)
    while len(chars) < length:
        chars.append(secrets.choice(all_chars))

    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def generate_passphrase(
    word_count: int = 4, separator: str = "-", add_number: bool = True
) -> str:
    """Generate a memorable random passphrase using secrets."""
    if word_count < 3 or word_count > 10:
        raise ValueError("Word count must be between 3 and 10.")

    words = [secrets.choice(PASSPHRASE_WORDS).capitalize() for _ in range(word_count)]
    if add_number:
        words.append(str(secrets.randbelow(900) + 100))
    return separator.join(words)


def print_report(result: Dict) -> None:
    """Print a clean strength report without echoing the password."""
    bar_len = 20
    filled = int(round((result["score"] / 100) * bar_len))
    bar = "#" * filled + "-" * (bar_len - filled)
    print("\n--- Strength Report ---")
    print(f"Score   : [{bar}] {result['score']}/100 ({result['rating']})")
    print(f"Entropy : ~{result['entropy_bits']} bits")
    print("Tips    :")
    for tip in result["feedback"]:
        print(f"  - {tip}")


def ask_yes_no(prompt: str, default: bool = True) -> bool:
    """Prompt the user for a y/n choice."""
    suffix = " [Y/n]: " if default else " [y/N]: "
    raw = input(prompt + suffix).strip().lower()
    if not raw:
        return default
    return raw in ("y", "yes")


def read_int(prompt: str, min_val: int, max_val: int, default: int) -> int:
    """Read an optional integer within bounds."""
    raw = input(f"{prompt} ({min_val}-{max_val}, default {default}): ").strip()
    if not raw:
        return default
    try:
        value = int(raw)
        if min_val <= value <= max_val:
            return value
    except ValueError:
        pass
    print(f"Using default value: {default}")
    return default


def main() -> None:
    """Interactive CLI menu for checking and generating passwords."""
    while True:
        print("\n=== Password Strength Toolkit ===")
        print("1. Check password strength (hidden input)")
        print("2. Generate strong random password")
        print("3. Generate memorable passphrase")
        print("0. Exit")

        choice = input("\nChoose an option: ").strip()

        if choice == "1":
            try:
                pw = getpass.getpass("Enter password to analyze (input hidden): ")
            except (EOFError, OSError):
                pw = input("Enter password to analyze: ")
            result = evaluate_password(pw)
            print_report(result)

        elif choice == "2":
            length = read_int("Password length", 8, 64, 16)
            use_upper = ask_yes_no("Include uppercase letters?", True)
            use_digits = ask_yes_no("Include numbers?", True)
            use_symbols = ask_yes_no("Include symbols?", True)
            password = generate_password(length, use_upper, use_digits, use_symbols)
            print(f"\nGenerated Password: {password}")
            print_report(evaluate_password(password))

        elif choice == "3":
            count = read_int("Number of words", 3, 8, 4)
            add_num = ask_yes_no("Append a 3-digit number?", True)
            phrase = generate_passphrase(count, "-", add_num)
            word_entropy = count * math.log2(len(PASSPHRASE_WORDS)) + (
                math.log2(900) if add_num else 0.0
            )
            print(f"\nGenerated Passphrase: {phrase}")
            print(f"Word-list entropy   : ~{word_entropy:.2f} bits ({len(PASSPHRASE_WORDS)}-word list)")
            print_report(evaluate_password(phrase))

        elif choice == "0":
            print("Stay safe online. Goodbye!")
            break

        else:
            print("Please enter a choice between 0 and 3.")


if __name__ == "__main__":
    main()
