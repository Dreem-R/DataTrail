from pathlib import Path

from datatrail.scanner.code.prisma import find_schema_files, load_schema, parse_schema

FIXTURES = Path(__file__).parent / "fixtures"


def columns(schema) -> list[str]:
    return [f"{f.model}.{f.field} -> {f.table}.{f.column}" for f in schema.fields]


def test_map_and_model_map():
    schema = load_schema(FIXTURES / "express_app")
    assert schema.files == ["prisma/schema.prisma"]
    assert columns(schema) == [
        "User.id -> users.id",
        "User.name -> users.name",
        "User.email -> users.email",
        "User.mobile -> users.mobile_no",
        "User.address -> users.address",
        "User.dob -> users.date_of_birth",  # @map(name: "...")
        "User.kycStatus -> users.kyc_status",  # enum column
        "User.website -> users.website",  # "//" inside a string is not a comment
        "Payment.id -> Payment.id",  # no @@map: the table is the model name
        "Payment.upiId -> Payment.upi_id",
        "Payment.userId -> Payment.user_id",
        "Payment.tags -> Payment.tags",
    ]


def test_field_details_and_relations_skipped():
    schema = load_schema(FIXTURES / "express_app")
    by_name = {(f.model, f.field): f for f in schema.fields}
    assert ("User", "payments") not in by_name  # relation lists have no column
    assert ("Payment", "user") not in by_name  # the foreign key is userId
    dob = by_name[("User", "dob")]
    assert (dob.type, dob.optional, dob.is_list, dob.line) == ("DateTime", True, False, 18)
    assert by_name[("Payment", "tags")].is_list


def test_multi_file_schema_folder():
    root = FIXTURES / "prisma_multi"
    assert [p.name for p in find_schema_files(root)] == [
        "company.prisma",
        "contact.prisma",
        "schema.prisma",
    ]
    schema = load_schema(root)
    assert columns(schema) == [
        "Company.id -> Company.id",
        "Company.name -> Company.name",
        "Company.gstin -> Company.gstin",
        "Contact.id -> contacts.id",
        "Contact.fullName -> contacts.full_name",
        "Contact.phone -> contacts.phone",
        "Contact.birthDate -> contacts.birth_date",
        "Contact.companyId -> contacts.company_id",  # relation to a model in another file
    ]
    assert {f.schema for f in schema.fields if f.model == "Contact"} == {"crm"}
    assert schema.fields[0].file == "prisma/schema/company.prisma"


def test_client_accessors_resolve_to_tables():
    schema = parse_schema(
        {"s.prisma": 'model UserProfile {\n  id Int @id\n  @@map("user_profiles")\n}\n'}
    )
    assert schema.model_for("userProfile") == "UserProfile"
    assert schema.table_for("userProfile") == "user_profiles"
    assert schema.table_for("order") is None
    assert schema.column_for("UserProfile", "id") == "id"


def test_unsupported_types_views_and_comments():
    text = """
    view ActiveUser {
      id    Int    @unique
      email String @map("email_address") // trailing comment
    }
    model Place {
      id       Int                      @id
      location Unsupported("geography") @map("geo")
      // note String
      @@ignore
    }
    """
    schema = parse_schema({"s.prisma": text})
    assert columns(schema) == [
        "ActiveUser.id -> ActiveUser.id",
        "ActiveUser.email -> ActiveUser.email_address",
        "Place.id -> Place.id",
        "Place.location -> Place.geo",
    ]


def test_no_schema():
    schema = load_schema(FIXTURES / "express_app" / "src")
    assert schema.files == [] and schema.fields == []
