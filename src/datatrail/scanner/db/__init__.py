"""Database scanner: read-only PostgreSQL (then MySQL) connectors and sampling.

Owner: Ruchak (Detection & data stores)
Scope: TABLESAMPLE sampling, per-column detection, MinHash value signatures over
salted hashes. Never stores or emits raw values.
"""
