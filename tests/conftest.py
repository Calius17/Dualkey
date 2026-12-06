"""Shared test fixtures: temporary database, seeded users, test client."""

import os
import sys

import pytest

# Make the project root importable when pytest is run from anywhere.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import create_app  # noqa: E402
import seed  # noqa: E402


@pytest.fixture
def app(tmp_path):
    """A fresh app on a throwaway database; the real DB is never touched."""
    application = create_app({
        "TESTING": True,
        "SECRET_KEY": "test-secret-key-not-for-production",
        "DATABASE": str(tmp_path / "test.db"),
    })
    seed.seed(application)
    return application


@pytest.fixture
def client(app):
    return app.test_client()
