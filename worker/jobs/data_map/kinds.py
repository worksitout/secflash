"""The kinds of visitor data the map knows, where each comes from (the map's first column) and
which ones identify a person. The words shown for them are in the web app (lib/dataMap).
Uses: nothing. Used by: worker.jobs.data_map (decode, tools, analyse, build, findings).
"""

IP = "ip"  # every request shows the visitor's IP address and browser
PAGE_ADDRESS = "page_address"
PAGE_ADDRESS_ID = "page_address_id"  # a page address with a user ID or an email in it
VISITOR_ID = "visitor_id"
OWN_COOKIE = "own_cookie"  # the company set a cookie of its own in the visitor's browser
USER_ID = "user_id"
EMAIL = "email"
PHONE = "phone"
NAME = "name"

# The map's first column: where a kind of data comes from.
SOURCE_OF = {
    IP: "page",
    PAGE_ADDRESS: "page",
    PAGE_ADDRESS_ID: "page",
    VISITOR_ID: "visitor",
    OWN_COOKIE: "visitor",
    USER_ID: "user",
    EMAIL: "user",
    PHONE: "user",
    NAME: "user",
}
# Data about one person, as opposed to a browser.
PERSONAL = {USER_ID, EMAIL, PHONE, NAME, PAGE_ADDRESS_ID}
# What lets a company recognise the visitor again: needs consent wherever it goes.
IDENTIFYING = PERSONAL | {VISITOR_ID, OWN_COOKIE}
# third-party-web categories whose business is following visitors.
TRACKING_CATEGORIES = {"ad", "analytics", "marketing", "social"}
