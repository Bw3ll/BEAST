from dataclasses import dataclass

@dataclass
class AntiDebugRecord:
    name: str
    address: str
    comment: str
    technique: str
    type: str
    extra: str

    def __str__(self):
        return "\n".join(
            str(value)
            for value in (
                self.name,
                self.address,
                self.comment,
                self.technique,
                self.type,
                self.extra,
            )
            if value is not None
        )

class AntiDebugLogger:
    records: list[AntiDebugRecord] = []

    @classmethod
    def log(cls, name: str, address: str = None, comment: str = None, technique: str = None, type: str = None, extra: str = None):
        ad_rec = AntiDebugRecord(name, address, comment, technique, type, extra)
        cls.records.append(ad_rec)

    @classmethod
    def print_records(cls):
        for record in cls.records:
            print(str(record),end="\n\n")

