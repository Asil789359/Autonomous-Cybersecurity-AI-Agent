"""
Configuration management for Autonomous Cybersecurity AI Agent
"""
import os
from pathlib import Path
from typing import Optional
from pydantic_settings import BaseSettings
from pydantic import Field


class Settings(BaseSettings):
    """Application settings loaded from environment variables"""
    
    # LLM Configuration
    openai_api_key: str = Field(default="", description="OpenAI API key")
    openai_model: str = Field(default="gpt-4", description="OpenAI model to use")
    
    # Server Configuration
    host: str = Field(default="0.0.0.0", description="Server host")
    port: int = Field(default=8000, description="Server port")
    debug: bool = Field(default=True, description="Debug mode")
    
    # Scan Configuration
    scan_timeout: int = Field(default=300, description="Scan timeout in seconds")
    max_depth: int = Field(default=3, description="Maximum crawl depth")
    rate_limit_delay: float = Field(default=1.0, description="Rate limit delay in seconds")
    
    # ChromaDB Configuration
    chroma_persist_dir: str = Field(
        default="./data/chroma_db", 
        description="ChromaDB persistence directory"
    )
    
    # Playwright Configuration
    headless: bool = Field(default=True, description="Run browser in headless mode")
    browser_timeout: int = Field(default=30000, description="Browser timeout in ms")
    
    # Project Paths
    project_root: Path = Path(__file__).parent.parent
    data_dir: Path = Field(default=None, description="Data directory")
    
    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"
        case_sensitive = False
    
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        if self.data_dir is None:
            self.data_dir = self.project_root / "data"
        self.data_dir.mkdir(parents=True, exist_ok=True)


# Global settings instance
settings = Settings()


def get_settings() -> Settings:
    """Get application settings"""
    return settings

