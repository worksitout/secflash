# Sample for sf-cr-sql (Lucky with Avram): a raw where clause built from a parameter inside a Lucky
# action's get block. Opengrep 2.0.0 finds it when the file is read alone, but not in the run that
# follows data across files, which the scan uses (server runs of 2026-11-25), so nothing is
# expected here.
class Users::Index < BrowserAction
  get "/users" do
    sort = params.get(:sort)
    users = UserQuery.new.where("name = '#{sort}'")
    html IndexPage, users: users
  end
end
