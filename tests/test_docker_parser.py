import pytest
from function.scan_trigger import parse_docker_image


@pytest.mark.parametrize(
    "input_image, expected",
    [
        ("nginx", ("docker.io", "library/nginx", "latest")),
        ("nginx:1.27", ("docker.io", "library/nginx", "1.27")),
        ("myuser/myimage", ("docker.io", "myuser/myimage", "latest")),
        ("myuser/myimage:v2.1", ("docker.io", "myuser/myimage", "v2.1")),
        ("  POSTGRES:15  ", ("docker.io", "library/postgres", "15")),
        ("https://hub.docker.com/r/library/redis:alpine", ("docker.io", "library/redis", "alpine")),
        ("hub.docker.com/_/ubuntu:latest", ("docker.io", "library/ubuntu", "latest")),
    ],
)
def test_parse_docker_image(input_image, expected):
    """Test parsing of various Docker image string formats."""
    result = parse_docker_image(input_image)
    assert result == expected
