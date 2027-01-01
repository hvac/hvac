import pytest

from hvac.api.auth_methods.token import Token


@pytest.fixture
def token_auth(mock_adapter):
    return Token(mock_adapter)


class TestToken:
    @pytest.mark.parametrize("allowed_policies", ["allowed_policies", None])
    @pytest.mark.parametrize("disallowed_policies", ["disallowed_policies", None])
    @pytest.mark.parametrize("orphan", ["orphan", None])
    @pytest.mark.parametrize("renewable", ["renewable", None])
    @pytest.mark.parametrize("path_suffix", ["path_suffix", None])
    @pytest.mark.parametrize("allowed_entity_aliases", ["allowed_entity_aliases", None])
    @pytest.mark.parametrize("token_period", ["token_period", None])
    @pytest.mark.parametrize("token_explicit_max_ttl", ["token_explicit_max_ttl", None])
    def test_create_or_update_role_optional_parameters(
        self,
        token_auth,
        allowed_policies,
        disallowed_policies,
        orphan,
        renewable,
        path_suffix,
        allowed_entity_aliases,
        token_period,
        token_explicit_max_ttl,
    ):
        params = {
            "allowed_policies": allowed_policies,
            "disallowed_policies": disallowed_policies,
            "orphan": orphan,
            "renewable": renewable,
            "path_suffix": path_suffix,
            "allowed_entity_aliases": allowed_entity_aliases,
            "token_period": token_period,
            "token_explicit_max_ttl": token_explicit_max_ttl,
        }
        expected = params.copy()

        _, rkwargs = token_auth.create_or_update_role("role_name", **params)

        assert "json" in rkwargs
        for key, value in expected.items():
            assert value is None or rkwargs["json"][key] == value

    @pytest.mark.parametrize("allowed_policies_glob", [["app-*"], None])
    @pytest.mark.parametrize("disallowed_policies_glob", [["admin-*"], None])
    @pytest.mark.parametrize("token_bound_cidrs", [["127.0.0.1/32"], None])
    @pytest.mark.parametrize("token_no_default_policy", [True, None])
    @pytest.mark.parametrize("token_num_uses", [5, None])
    @pytest.mark.parametrize("token_type", ["default-service", None])
    def test_create_or_update_role_additional_parameters(
        self,
        token_auth,
        allowed_policies_glob,
        disallowed_policies_glob,
        token_bound_cidrs,
        token_no_default_policy,
        token_num_uses,
        token_type,
    ):
        # Parameters requested in issue #1012
        params = {
            "allowed_policies_glob": allowed_policies_glob,
            "disallowed_policies_glob": disallowed_policies_glob,
            "token_bound_cidrs": token_bound_cidrs,
            "token_no_default_policy": token_no_default_policy,
            "token_num_uses": token_num_uses,
            "token_type": token_type,
        }

        _, rkwargs = token_auth.create_or_update_role("role_name", **params)

        assert "json" in rkwargs
        for key, value in params.items():
            if value is None:
                assert key not in rkwargs["json"]
            else:
                assert rkwargs["json"][key] == value

    def test_create_or_update_role_falsy_and_default_values(self, token_auth):
        # Default call omits newly added optional parameters from payload
        _, default_kwargs = token_auth.create_or_update_role("role_name")
        assert default_kwargs["json"] == {"orphan": False, "renewable": True}

        # Explicit falsy values (False, 0, []) are preserved rather than stripped
        falsy_params = {
            "allowed_policies_glob": [],
            "disallowed_policies_glob": [],
            "token_bound_cidrs": [],
            "token_no_default_policy": False,
            "token_num_uses": 0,
            "token_type": "default-batch",
        }
        _, falsy_kwargs = token_auth.create_or_update_role("role_name", **falsy_params)
        for key, value in falsy_params.items():
            assert falsy_kwargs["json"][key] == value
