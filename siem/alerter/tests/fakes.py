"""A stand-in for Elasticsearch: remembers the searches it was asked and returns canned answers in order."""


class FakeSearch:
    def __init__(self, *answers):
        self.answers = list(answers)
        self.bodies = []

    def search(self, index, body):
        self.bodies.append(body)
        return self.answers.pop(0) if self.answers else {}


def bucket(key, count, first="2026-12-29T10:00:00.000Z", last="2026-12-29T10:04:00.000Z", **extra):
    return {"key": key, "doc_count": count, "first": {"value_as_string": first},
            "last": {"value_as_string": last}} | extra


def groups(*buckets):
    return {"aggregations": {"groups": {"buckets": list(buckets)}}}
