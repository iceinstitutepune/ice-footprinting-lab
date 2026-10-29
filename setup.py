from setuptools import find_packages, setup

setup(
    name="ice-footprinting-lab",
    version="1.0.0",
    description="ICE Institute Footprinting & Reconnaissance Lab for Kali Linux",
    author="ICE Institute of Cyber Excellence",
    packages=find_packages(),
    python_requires=">=3.8",
    entry_points={
        "console_scripts": [
            "ice-recon=ice_recon.cli:main",
        ],
    },
    classifiers=[
        "Environment :: Console",
        "Intended Audience :: Education",
        "Topic :: Security",
        "Operating System :: POSIX :: Linux",
        "Programming Language :: Python :: 3",
    ],
)
