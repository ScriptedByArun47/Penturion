import pytest
from fastapi.testclient import TestClient

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.main import app
from app.core.database import Base, get_db

from app.core.security import create_access_token
from app.models.user import User


@pytest.fixture
def client():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    TestingSessionLocal = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=engine,
    )

    Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


@pytest.fixture
def auth_client(client, reviewer_token):
    token, _ = reviewer_token
    client.headers.update(
        {"Authorization": f"Bearer {token}"}
    )
    return client


@pytest.fixture
def reviewer_token(client):
    from app.core.database import get_db

    db_generator = app.dependency_overrides[get_db]()
    db = next(db_generator)

    try:
        reviewer = User(
            email="reviewer@example.com",
            password_hash="test-only-not-a-real-password-hash",
            role="reviewer",
            is_active=True,
        )

        db.add(reviewer)
        db.commit()
        db.refresh(reviewer)

        token = create_access_token(reviewer.id)
        return token, reviewer.id
    finally:
        db_generator.close()


@pytest.fixture
def second_auth_client(client):
    from app.core.database import get_db

    db_generator = app.dependency_overrides[get_db]()
    db = next(db_generator)

    try:
        user = User(
            email="seconduser@example.com",
            password_hash="test-only-not-a-real-password-hash",
            role="user",
            is_active=True,
        )

        db.add(user)
        db.commit()
        db.refresh(user)

        token = create_access_token(user.id)
        user_id = user.id
    finally:
        db_generator.close()

    client.headers.update({
        "Authorization": f"Bearer {token}"
    })

    return client, user_id


@pytest.fixture
def target_id(auth_client):
    project_response = auth_client.post(
        "/api/v1/projects",
        json={
            "name": "Authorization Test Project",
            "description": "Automated test",
            "status": "active",
        },
    )

    assert project_response.status_code == 201
    project_id = project_response.json()["id"]

    target_response = auth_client.post(
        f"/api/v1/projects/{project_id}/targets",
        json={
            "value": "example.com",
            "target_type": "domain",
            "notes": "Test target",
        },
    )

    assert target_response.status_code == 201
    return target_response.json()["id"]


@pytest.fixture
def authorization_request(auth_client, target_id):
    response = auth_client.post(
        "/api/v1/authorization-requests",
        json={
            "target_id": target_id,
            "evidence_reference": "test-evidence-001",
            "requested_scope": '["example.com"]',
            "requested_by": "test-requester",
        },
    )

    assert response.status_code == 201
    return response.json()


def test_create_authorization_request(
    auth_client,
    target_id,
):
    response = auth_client.post(
        "/api/v1/authorization-requests",
        json={
            "target_id": target_id,
            "evidence_reference": "test-evidence-002",
            "requested_scope": '["example.com"]',
            "requested_by": "test-requester",
        },
    )

    assert response.status_code == 201

    data = response.json()
    assert data["target_id"] == target_id
    assert data["status"] == "pending"
    assert data["reviewed_by"] is None


def test_create_request_for_missing_target(auth_client):
    response = auth_client.post(
        "/api/v1/authorization-requests",
        json={
            "target_id": "00000000-0000-0000-0000-000000000000",
            "evidence_reference": "test-evidence",
            "requested_scope": "example.com",
            "requested_by": "test-requester",
        },
    )

    assert response.status_code == 404


def test_get_authorization_request(
    auth_client,
    authorization_request,
):
    request_id = authorization_request["id"]

    response = auth_client.get(
        f"/api/v1/authorization-requests/{request_id}"
    )

    assert response.status_code == 200
    assert response.json()["id"] == request_id


def test_list_authorization_requests(
    auth_client,
    authorization_request,
):
    response =auth_client.get(
        "/api/v1/authorization-requests"
    )

    assert response.status_code == 200
    assert len(response.json()) == 1



def test_approve_request_updates_target(
    auth_client,
    authorization_request,
    target_id,
    reviewer_token,
):
    token, reviewer_id = reviewer_token
    request_id = authorization_request["id"]

    review_response = auth_client.patch(
        f"/api/v1/authorization-requests/{request_id}/review",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "status": "approved",
            "review_reason": "Automated workflow test",
        },
    )

    assert review_response.status_code == 200

    reviewed = review_response.json()
    assert reviewed["status"] == "approved"
    assert reviewed["reviewed_by"] == reviewer_id
    assert reviewed["reviewed_at"] is not None

    target_response = auth_client.get(
        f"/api/v1/targets/{target_id}"
    )

    assert target_response.status_code == 200
    assert target_response.json()["authorization_status"] == "approved"



def test_reject_request_updates_target(
   auth_client,
    authorization_request,
    target_id,
    reviewer_token,
):
    token, reviewer_id = reviewer_token
    request_id = authorization_request["id"]

    review_response = auth_client.patch(
        f"/api/v1/authorization-requests/{request_id}/review",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "status": "rejected",
            "review_reason": "Automated rejection test",
        },
    )

    assert review_response.status_code == 200

    reviewed = review_response.json()
    assert reviewed["status"] == "rejected"
    assert reviewed["reviewed_by"] == reviewer_id

    target_response = auth_client.get(
        f"/api/v1/targets/{target_id}"
    )

    assert target_response.json()["authorization_status"] == "rejected"




def test_already_reviewed_request_cannot_be_reviewed_again(
    auth_client,
    authorization_request,
    reviewer_token,
):
    token, _ = reviewer_token
    request_id = authorization_request["id"]
    review_url = (
        f"/api/v1/authorization-requests/{request_id}/review"
    )
    headers = {"Authorization": f"Bearer {token}"}

    first_response = auth_client.patch(
        review_url,
        headers=headers,
        json={
            "status": "approved",
            "review_reason": "First review",
        },
    )

    assert first_response.status_code == 200

    second_response = auth_client.patch(
        review_url,
        headers=headers,
        json={
            "status": "rejected",
            "review_reason": "Second review",
        },
    )

    assert second_response.status_code == 409
    
    
def test_requester_identity_cannot_be_spoofed(
    auth_client,
    target_id,
):
    response = auth_client.post(
        "/api/v1/authorization-requests",
        json={
            "target_id": target_id,
            "evidence_reference": "identity-test",
            "requested_scope": '["example.com"]',
            "requested_by": "victim@example.com",
        },
    )

    assert response.status_code == 201

    # The authenticated user's identity must be used,
    # not the identity submitted in the request body.
    assert response.json()["requested_by"] == "reviewer@example.com"


def test_user_cannot_list_another_users_requests(
    auth_client,
    authorization_request,
    second_auth_client,
):
    second_client, _ = second_auth_client

    response = second_client.get(
        "/api/v1/authorization-requests"
    )

    assert response.status_code == 200
    assert all(
        item["id"] != authorization_request["id"]
        for item in response.json()
    )


def test_user_cannot_get_another_users_request(
    auth_client,
    authorization_request,
    second_auth_client,
):
    second_client, _ = second_auth_client

    response = second_client.get(
        f"/api/v1/authorization-requests/"
        f"{authorization_request['id']}"
    )

    assert response.status_code == 404
    

def test_successful_authorization_revocation(
    auth_client,
    authorization_request,
    target_id,
    reviewer_token,
):
    token, reviewer_id = reviewer_token
    request_id = authorization_request["id"]

    # Approve first.
    auth_client.patch(
        f"/api/v1/authorization-requests/{request_id}/review",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "status": "approved",
            "review_reason": "Approved for testing",
        },
    )

    # Revoke approval.
    response = auth_client.patch(
        f"/api/v1/authorization-requests/{request_id}/revoke",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 200

    data = response.json()
    assert data["status"] == "revoked"
    assert data["revoked_by"] == reviewer_id
    assert data["revoked_at"] is not None

    target_response = auth_client.get(
        f"/api/v1/targets/{target_id}"
    )

    assert target_response.json()["authorization_status"] == "revoked"


def test_already_revoked_request_cannot_be_revoked_again(
    auth_client,
    authorization_request,
    reviewer_token,
):
    token, _ = reviewer_token
    request_id = authorization_request["id"]
    headers = {"Authorization": f"Bearer {token}"}

    auth_client.patch(
        f"/api/v1/authorization-requests/{request_id}/review",
        headers=headers,
        json={
            "status": "approved",
            "review_reason": "Approved",
        },
    )

    first_response = auth_client.patch(
        f"/api/v1/authorization-requests/{request_id}/revoke",
        headers=headers,
    )

    assert first_response.status_code == 200

    second_response = auth_client.patch(
        f"/api/v1/authorization-requests/{request_id}/revoke",
        headers=headers,
    )

    assert second_response.status_code == 409


def test_pending_request_cannot_be_revoked(
    auth_client,
    authorization_request,
):
    response = auth_client.patch(
        f"/api/v1/authorization-requests/"
        f"{authorization_request['id']}/revoke"
    )

    assert response.status_code == 409


def test_rejected_request_cannot_be_revoked(
    auth_client,
    authorization_request,
):
    request_id = authorization_request["id"]

    auth_client.patch(
        f"/api/v1/authorization-requests/{request_id}/review",
        json={
            "status": "rejected",
            "review_reason": "Rejected",
        },
    )

    response = auth_client.patch(
        f"/api/v1/authorization-requests/{request_id}/revoke"
    )

    assert response.status_code == 409


def test_non_reviewer_cannot_revoke_authorization(
    auth_client,
    authorization_request,
    reviewer_token,
    second_auth_client,
):
    token, _ = reviewer_token
    request_id = authorization_request["id"]

    auth_client.patch(
        f"/api/v1/authorization-requests/{request_id}/review",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "status": "approved",
            "review_reason": "Approved",
        },
    )

    second_client, _ = second_auth_client

    response = second_client.patch(
        f"/api/v1/authorization-requests/{request_id}/revoke"
    )

    assert response.status_code == 403


def test_revoking_one_approval_preserves_another(
    auth_client,
    authorization_request,
    target_id,
    reviewer_token,
):
    token, _ = reviewer_token
    headers = {"Authorization": f"Bearer {token}"}

    first_id = authorization_request["id"]

    # Create another authorization request for the same target.
    second_response = auth_client.post(
        "/api/v1/authorization-requests",
        json={
            "target_id": target_id,
            "evidence_reference": "second-approval",
            "requested_scope": '["example.com"]',
            "requested_by": "test-requester",
        },
    )

    assert second_response.status_code == 201
    second_id = second_response.json()["id"]

    # Approve both requests.
    for request_id in (first_id, second_id):
        response = auth_client.patch(
            f"/api/v1/authorization-requests/{request_id}/review",
            headers=headers,
            json={
                "status": "approved",
                "review_reason": "Approved",
            },
        )
        assert response.status_code == 200

    # Revoke the first approval.
    response = auth_client.patch(
        f"/api/v1/authorization-requests/{first_id}/revoke",
        headers=headers,
    )

    assert response.status_code == 200

    target_response = auth_client.get(
        f"/api/v1/targets/{target_id}"
    )

    assert target_response.json()["authorization_status"] == "approved"

    # Revoke the second approval.
    response = auth_client.patch(
        f"/api/v1/authorization-requests/{second_id}/revoke",
        headers=headers,
    )

    assert response.status_code == 200

    target_response = auth_client.get(
        f"/api/v1/targets/{target_id}"
    )

    assert target_response.json()["authorization_status"] == "revoked"


def test_reviewer_can_list_and_view_other_users_authorization_requests(client):
    from app.core.database import get_db
    from app.models.project import Project
    from app.models.target import Target

    db_gen = app.dependency_overrides[get_db]()
    db = next(db_gen)
    try:
        owner = User(
            email="requester-user@example.com",
            password_hash="test-only-not-a-real-password-hash",
            role="user",
            is_active=True,
        )
        other_user = User(
            email="other-user@example.com",
            password_hash="test-only-not-a-real-password-hash",
            role="user",
            is_active=True,
        )
        reviewer = User(
            email="queue-reviewer@example.com",
            password_hash="test-only-not-a-real-password-hash",
            role="reviewer",
            is_active=True,
        )
        db.add_all([owner, other_user, reviewer])
        db.flush()

        project = Project(name="Client App", owner_id=owner.id)
        db.add(project)
        db.flush()

        target = Target(
            project_id=project.id,
            value="client.example.com",
            target_type="domain",
            authorization_status="pending",
        )
        db.add(target)
        db.commit()
        db.refresh(target)

        owner_token = create_access_token(owner.id)
        other_token = create_access_token(other_user.id)
        reviewer_token = create_access_token(reviewer.id)
        target_id = target.id
    finally:
        db_gen.close()

    create_res = client.post(
        "/api/v1/authorization-requests",
        headers={"Authorization": f"Bearer {owner_token}"},
        json={
            "target_id": target_id,
            "evidence_reference": "signed-loa.pdf",
            "requested_scope": '["client.example.com"]',
            "requested_by": "requester-user@example.com",
        },
    )
    assert create_res.status_code == 201
    req_id = create_res.json()["id"]

    # Regular unrelated user cannot list or view owner's request.
    other_list = client.get(
        "/api/v1/authorization-requests",
        headers={"Authorization": f"Bearer {other_token}"},
    )
    assert other_list.status_code == 200
    assert other_list.json() == []

    # Reviewer sees the pending request with target_value populated.
    rev_list = client.get(
        "/api/v1/authorization-requests",
        headers={"Authorization": f"Bearer {reviewer_token}"},
    )
    assert rev_list.status_code == 200
    items = rev_list.json()
    assert len(items) == 1
    assert items[0]["id"] == req_id
    assert items[0]["target_value"] == "client.example.com"
    assert items[0]["target_type"] == "domain"

    rev_get = client.get(
        f"/api/v1/authorization-requests/{req_id}",
        headers={"Authorization": f"Bearer {reviewer_token}"},
    )
    assert rev_get.status_code == 200
    assert rev_get.json()["target_value"] == "client.example.com"
