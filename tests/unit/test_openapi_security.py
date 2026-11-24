"""OpenAPI documentation mirrors the real middleware-enforced Bearer boundary."""


def test_swagger_has_bearer_authorize_and_protected_routes_are_marked():
    from app.main import create_app

    app = create_app()
    schema = app.openapi()
    scheme = schema["components"]["securitySchemes"]["BearerAuth"]
    assert scheme["type"] == "http"
    assert scheme["scheme"] == "bearer"
    assert schema["paths"]["/api/v1/users/me"]["get"]["security"] == [{"BearerAuth": []}]
    assert "security" not in schema["paths"]["/api/v1/auth/login"]["post"]
    assert "security" not in schema["paths"]["/health/ready"]["get"]


def test_openapi_matches_every_pep_policy_and_is_cached():
    from fastapi.routing import APIRoute

    from app.main import create_app
    from app.policies.registry import ENDPOINT_POLICIES

    app = create_app()
    schema = app.openapi()
    assert schema is app.openapi()
    for route in app.routes:
        if not isinstance(route, APIRoute):
            continue
        policy = ENDPOINT_POLICIES[route.name]
        for method in route.methods:
            operation = schema["paths"][route.path_format][method.lower()]
            if policy.public:
                assert "security" not in operation, (method, route.path)
            else:
                assert operation["security"] == [{"BearerAuth": []}], (method, route.path)
