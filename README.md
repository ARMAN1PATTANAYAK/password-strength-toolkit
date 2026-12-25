# Password Strength Toolkit

A security-focused **Python** CLI tool that evaluates password strength, estimates entropy bits, warns against common patterns, and generates strong random passwords or passphrases using Python's cryptographically secure `secrets` module.

Passwords are **never** stored, logged, or echoed back during analysis.

## Features

- Hidden password input using `getpass`
- 0–100 strength score with progress bar and rating (`Very Weak` to `Very Strong`)
- Approximate entropy estimation (bits)
- Detection for common weak passwords, repeated characters (`aaa`), sequences (`1234`, `abcd`), and keyboard walks (`qwerty`)
- Actionable suggestions to improve weak passwords
- Strong random password generator (custom length & character sets)
- Memorable passphrase generator (`Word-Word-Word-Word-123`)

## How to Run

Requires **Python 3.8+** (standard library only).

```bash
python password_toolkit.py
```

## Running Tests

```bash
python -m unittest test_password_toolkit.py
```

## Project Structure

```text
password-strength-toolkit/
├── password_toolkit.py       # Analyzer, generator, and CLI menu
├── test_password_toolkit.py  # Unit tests
├── .gitignore
├── LICENSE
└── README.md
```

## What I Learned

- Why `secrets` should be used instead of `random` for security-sensitive generation
- Basic password entropy estimation with `math.log2`
- Pattern detection for sequences and repeated runs
- Handling hidden console input with `getpass`

## License

MIT License — see [LICENSE](LICENSE).
