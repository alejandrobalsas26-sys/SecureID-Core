from pydantic import BaseModel, ConfigDict


class StrictModel(BaseModel):
    """Input base: unknown fields are rejected (anti mass-assignment)."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Message(BaseModel):
    detail: str
