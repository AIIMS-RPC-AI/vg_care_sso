#!/usr/bin/env python

"""The setup script."""

from setuptools import find_packages, setup

with open("README.md") as readme_file:
    readme = readme_file.read()

requirements = [
    "celery",
    "django",
    "djangorestframework",
    "django-environ",
    "django-filter",
    "djangorestframework-simplejwt",
    "pyjwt[crypto]",
]

setup(
    author="Open Healthcare Network",
    author_email="info@ohc.network",
    python_requires=">=3.13",
    classifiers=[
        "Development Status :: 2 - Pre-Alpha",
        "Intended Audience :: Developers",
        "License :: OSI Approved :: MIT License",
        "Natural Language :: English",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.13",
    ],
    description="Sign in to CARE through an OpenID Connect provider (vg_sso Keycloak), with department and role sync",
    install_requires=requirements,
    license="MIT license",
    long_description=readme,
    long_description_content_type="text/markdown",
    include_package_data=True,
    keywords="vg_care_sso",
    name="vg_care_sso",
    packages=find_packages(include=["vg_care_sso", "vg_care_sso.*"]),
    url="https://github.com/ohcnetwork/vg_care_sso",
    version="0.1.0",
    zip_safe=False,
)
