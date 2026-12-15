"""Project configuration and API key validation."""

import os
from typing import Optional


class Config:
    """Configuration manager for the POLIS.AI application."""

    @staticmethod
    def validate_api_key() -> None:
        """
        Validate that the Google API key is available.

        Raises:
            ValueError: If the GOOGLE_API_KEY environment variable is not set.
        """
        api_key = os.getenv("GOOGLE_API_KEY")

        if not api_key:
            raise ValueError(
                "GOOGLE_API_KEY environment variable not set. "
                "Please set it in your .env file or environment."
            )

        # Basic format validation - Gemini API keys typically start with "AQ."
        if not api_key.startswith("AQ."):
            raise ValueError(
                "Invalid GOOGLE_API_KEY format. "
                "Expected format starting with 'AQ.'"
            )

    @staticmethod
    def get_access_tags() -> list:
        """Return the list of valid access tags."""
        return ["public", "private", "confidential", "admin"]

    @staticmethod
    def get_departments() -> list:
        """Return the list of valid departments."""
        return [
            "Legal",
            "HR",
            "Engineering",
            "Security",
            "Finance",
            "Operations",
            "Company-Wide",
        ]

    @staticmethod
    def get_categories() -> list:
        """Return the list of valid categories."""
        return [
            "Security",
            "Privacy",
            "HR",
            "Governance",
            "Compliance",
            "Operations",
        ]