"""Account export/delete and tenant_id on JWT users."""

from pkg.auth import jwt_auth


def test_signup_has_tenant_and_export_delete():
    jwt_auth._users.clear()
    jwt_auth._bootstrap_attempted = True
    user = jwt_auth.create_user("a@example.com", "secret12")
    assert user["tenant_id"] == user["id"]

    exported = jwt_auth.export_user_account(user["id"])
    assert exported["account"]["email"] == "a@example.com"

    assert jwt_auth.delete_user_account(user["id"]) is True
    assert jwt_auth.authenticate("a@example.com", "secret12") is None