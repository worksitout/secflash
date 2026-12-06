"""SF-EXP codes for the logged-in visit with two test accounts (501 to 504, "Access between
accounts"), with our preset text: one account reads another's data (proven), an account's data
served with no session (proven), and the two lower-confidence ones that say "it looks like".
Uses: core.codes.model, core.codes.stack_examples. Used by: core.codes.
"""

from core.codes.model import Code, Preset, Snippet
from core.codes.stack_examples import owasp_cs

ACCESS = ("access_check",)

_IDOR = owasp_cs("Insecure_Direct_Object_Reference_Prevention")
_AUTHZ = owasp_cs("Authorization")
_API1 = (
    "OWASP API Security: Broken object level authorization",
    "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/",
)
_SUPABASE_RLS = (
    "Supabase: Row Level Security",
    "https://supabase.com/docs/guides/database/postgres/row-level-security",
)
_RLS_SQL = Snippet(
    "SQL (Supabase)",
    "alter table public.orders enable row level security;\n"
    'create policy "own rows" on public.orders\n'
    "  for select using (auth.uid() = user_id);",
)
_OWNER_CHECKS = (
    Snippet(
        "Express",
        'app.get("/api/orders/:id", requireLogin, async (req, res) => {\n'
        "  const order = await db.orders.findById(req.params.id)\n"
        "  // the owner comes from the session, never from the address\n"
        "  if (!order || order.userId !== req.user.id) return res.sendStatus(404)\n"
        "  res.json(order)\n"
        "})",
    ),
    Snippet(
        "Django",
        "def order(request, order_id):\n"
        "    # filtering on the signed-in user makes another user's ID a 404\n"
        "    order = get_object_or_404(Order, id=order_id, user=request.user)\n"
        "    return JsonResponse(order.as_dict())",
    ),
    Snippet(
        "FastAPI",
        '@app.get("/api/orders/{order_id}")\n'
        "def order(order_id: int, user: User = Depends(current_user)):\n"
        "    row = db.get(Order, order_id)\n"
        "    if row is None or row.user_id != user.id:\n"
        "        raise HTTPException(404)\n"
        "    return row",
    ),
    _RLS_SQL,
)

ACCESS_CODES: list[Code] = [
    Code(
        "SF-EXP-501",
        "One account can read another account's data",
        ("access.other_account_can_read",),
        passed="Test account B couldn't read test account A's own addresses",
        sources=ACCESS,
        preset=Preset(
            why="Signed in as test account B, we asked for an address that belongs to test "
            "account A and got A's answer. Any signed-in user can do the same with any other "
            "user's ID, so every user's data behind this address is readable by all of them.",
            steps=(
                "On the server, load the record and compare its owner with the user of the "
                "session before answering. Never trust an ID from the address or the request.",
                "Answer 404 (or 403) when the record isn't the signed-in user's.",
                "Supabase: turn on Row Level Security for the table and add a select policy "
                "that returns only the user's own rows.",
                "Look for the same mistake on the write side (edit, delete): this check only "
                "reads, so it can't see those.",
                "Re-check this issue afterwards.",
            ),
            examples=_OWNER_CHECKS,
            false_alarm="Not a problem when the two test accounts are meant to share this "
            "record (the same team or organisation). Use two accounts that share nothing.",
            refs=(_IDOR, _API1, _SUPABASE_RLS),
        ),
        owasp=("A01",),
        cwe=(639,),
    ),
    Code(
        "SF-EXP-502",
        "An account's data is served without signing in",
        ("access.open_without_login",),
        passed="Test account A's own addresses answered nothing without a session",
        sources=ACCESS,
        preset=Preset(
            why="An address that test account A's pages use gave A's answer to a request with "
            "no session at all. Anyone who knows or guesses the address reads that user's data "
            "without an account.",
            steps=(
                "Require a signed-in session for the address, then check that the signed-in "
                "user owns the record.",
                "Supabase: turn on Row Level Security for the table; a policy for the anon "
                "role should return nothing private.",
                "If the address is a share link on purpose, make its token long and random, "
                "and let the user turn it off.",
                "Re-check this issue afterwards.",
            ),
            examples=_OWNER_CHECKS,
            false_alarm="Fine for something the user published on purpose, such as a public "
            "profile or a share link with a long random token.",
            refs=(_AUTHZ, _API1, _SUPABASE_RLS),
        ),
        owasp=("A01",),
        cwe=(306, 639),
    ),
    Code(
        "SF-EXP-503",
        "Another account gets the same answer (worth a look)",
        ("access.same_for_other_account",),
        sources=ACCESS,
        preset=Preset(
            why="It looks like an address with an ID in it answers the same for another account "
            "or for nobody, and the answer holds personal data. We found no proof that the "
            "answer belongs to one user only, so it may be shared on purpose.",
            steps=(
                "Open the address and decide whether every user should see this answer.",
                "If it is one user's own, check the record's owner against the session on the "
                "server before answering.",
                "If it is shared on purpose, mark this issue as expected.",
            ),
            false_alarm="Product pages, public profiles, team records and lists that are the "
            "same for everyone all look like this.",
            refs=(_IDOR,),
        ),
        owasp=("A01",),
        cwe=(639,),
    ),
    Code(
        "SF-EXP-504",
        "One account's pages receive another account's details",
        ("access.other_account_in_response",),
        passed="Neither test account's pages received the other account's details",
        sources=ACCESS,
        preset=Preset(
            why="It looks like the app sends one user's email, login name or user ID to "
            "another signed-in user: an answer one test account got held the other account's "
            "own value. Lists that aren't filtered per user, and Supabase tables without Row "
            "Level Security, do this.",
            steps=(
                "Check the address in the evidence: should this user see the other one at all?",
                "Filter lists on the server by the signed-in user, and send only the fields "
                "the page shows.",
                "Supabase: turn on Row Level Security for the table and add a policy that "
                "returns only the user's own rows.",
                "If the two users are meant to see each other (a team, a public profile), "
                "mark this issue as expected.",
            ),
            examples=(_RLS_SQL,),
            false_alarm="Expected when both test accounts are in the same team or "
            "organisation, or when one of them posted something public.",
            refs=(_API1, _SUPABASE_RLS),
        ),
        owasp=("A01",),
        cwe=(200,),
    ),
]
