"""Sample for own-py-random: a login code and a reset token made with the fast random generator.
And own-py-clock-token: a reset token that is a hash of the email and the time."""
import hashlib
import random
import string
import time
from datetime import datetime


def send_code(user):
    otp = str(random.randint(100, 999))  # expect: own-py-random
    user.reset_token = "".join(random.choice(string.ascii_letters) for _ in range(20))  # expect: own-py-random
    return otp


def reset_link(email):
    token = hashlib.md5(f"{email}:{datetime.now()}".encode()).hexdigest()  # expect: own-py-clock-token
    session_id = hashlib.sha256(str(time.time()).encode()).hexdigest()  # expect: own-py-clock-token
    return token, session_id
