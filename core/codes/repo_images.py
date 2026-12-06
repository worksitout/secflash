"""SF-CLD codes 912 and 913 (beside SF-CLD-911) for what a deep read of a base image
finds besides packages with holes (SF-CLD-911): a key in the image's files or settings, and a
risky setting the image was built with. The words are ours, for someone who doesn't write code.
Uses: core.codes.model, core.codes.cloud_setup (the check_id prefix and shared links).
Used by: core.codes, worker.jobs.cloud_setup.image_deep.
"""

from core.codes.cloud_setup import DOCKER_BEST, DOCKER_SECRETS, IMAGE, OWASP_SECRETS
from core.codes.model import Code, Preset

REPO_IMAGES: tuple[Code, ...] = (
    Code(
        "SF-CLD-912",
        "Key inside the base image",
        (f"{IMAGE}keys",),
        attack=("T1552.001",),
        preset=Preset(
            why="The image your Dockerfile builds on holds something shaped like a key or "
            "password, in one of its files or in its settings. The settings are its "
            "environment variables and build steps. Everyone who can pull the image can read "
            "it, and your container carries it along.",
            steps=(
                "Look at the place named in the evidence: a file path inside the image, or the "
                "image's settings, which docker inspect and docker history show.",
                "If the image is yours, revoke the key at the service that issued it, create a "
                "new one and rebuild the image without it: pass keys when the container starts, "
                "or with a build secret.",
                "If the image is someone else's, move FROM to an image without the key and tell "
                "its maintainers.",
            ),
            false_alarm="Images often ship sample keys for tests and documentation. A sample "
            "that opens nothing is no leak.",
            refs=(DOCKER_SECRETS, OWASP_SECRETS),
        ),
        owasp=("A07",),
        cwe=(798,),
    ),
    Code(
        "SF-CLD-913",
        "Risky setting in the base image",
        (f"{IMAGE}setup",),
        preset=Preset(
            why="The image your Dockerfile builds on was built with a setting that widens what "
            "an attacker can reach, such as an open SSH port or commands run through sudo. Your "
            "container starts from the same settings.",
            steps=(
                "Read the settings named in the evidence.",
                "Undo them in your own Dockerfile where you can (don't publish the port, don't "
                "start the SSH server), or move FROM to an image without them.",
                "Push the change: the next code scan closes this issue.",
            ),
            false_alarm="A setting your own Dockerfile overrides, or a port your host never "
            "publishes, changes nothing in the running container.",
            refs=(DOCKER_BEST,),
        ),
        owasp=("A02",),
        cwe=(1188,),
    ),
)
