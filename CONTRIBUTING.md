# Contributing to ghaaudit

Thanks for your interest in contributing! Here's how you can help.

## Development Setup

1. Clone the repository:
   ```bash
   git clone https://github.com/kriskimmerle/ghaaudit.git
   cd ghaaudit
   ```

2. Install dependencies:
   ```bash
   pip install -e .
   pip install -r requirements-dev.txt  # if available
   ```

3. Run tests:
   ```bash
   pytest tests/
   ```

## Making Changes

1. Create a new branch for your feature or fix:
   ```bash
   git checkout -b feature/your-feature-name
   ```

2. Make your changes and add tests if applicable

3. Run the linter:
   ```bash
   ruff check .
   ```

4. Commit with a clear message:
   ```bash
   git commit -m "Add feature: description of change"
   ```

## Pull Request Process

1. Push your branch to your fork
2. Open a pull request against the main branch
3. Describe what your PR does and reference any related issues
4. Wait for review - we'll try to respond within a few days

## Code Style

- Follow PEP 8 conventions
- Use type hints where possible
- Add docstrings to public functions
- Keep functions focused and small

## Reporting Issues

Found a bug? Have a feature request? Open an issue with:
- Clear description of the problem or suggestion
- Steps to reproduce (for bugs)
- Expected vs actual behavior
- Your environment (OS, Python version)

## Questions?

Open an issue with the "question" label and we'll help you out.
