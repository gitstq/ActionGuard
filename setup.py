import os

# Fix setup.py missing import
if not os.path.exists("README.md"):
    long_description = "ActionGuard - A lightweight GitHub Actions security audit engine."
else:
    long_description = open("README.md").read()

from setuptools import setup, find_packages

setup(
    name="actionguard",
    version="1.0.0",
    description="A lightweight GitHub Actions security audit engine",
    long_description=long_description,
    long_description_content_type="text/markdown",
    author="ActionGuard Team",
    license="MIT",
    python_requires=">=3.8",
    packages=find_packages(),
    entry_points={
        "console_scripts": [
            "actionguard=actionguard.cli:main",
        ],
    },
    classifiers=[
        "Development Status :: 5 - Production/Stable",
        "Intended Audience :: Developers",
        "Intended Audience :: System Administrators",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Topic :: Security",
        "Topic :: Software Development :: Quality Assurance",
    ],
)
