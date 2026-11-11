from pydantic import BaseModel, Field

DEFAULT_FILE_CONTENT_LENGTH = 64 * 1024
MAX_FILE_CONTENT_LENGTH = 1024 * 1024


class FileContent(BaseModel):
    """One range of a file observable's content."""

    size: int = Field(description="size of the whole file in bytes")
    offset: int
    length: int = Field(description="how many bytes of the file content covers; in text mode up to 3 fewer than "
                                    "asked for when the range ends inside a character, which the next range starts with")
    next_offset: int | None = Field(description="the offset of the next range, null at the end of the file")
    content: str
