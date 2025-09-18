import sys
"""
My Python trainging file.
"""

def greeting(name: str) -> str:
    """Returns a greeting message."""
    return f"Hello, {name}! Welcome with Python."

if __name__ == "__main__":
    if len(sys.argv) > 1:
        name = sys.argv[1]
    else:
        name = "World"
    print(greeting(name))