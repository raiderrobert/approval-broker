# Connect a Google account

**Nobody has tried this with a real Google account yet.** The tests use a fake Google server.

1. Create a Google Cloud project used only for this. Turn on the Gmail, Calendar and Drive APIs and their MCP services. Follow [Google's setup guide](https://developers.google.com/workspace/guides/configure-mcp-servers).
2. Create a client of type "Desktop app" and select **Use this client for an AI-powered agent**. Google's MCP services reject clients without that setting. Do not leave the project in "Testing", because Google then ends sign-ins after seven days.
3. Turn on Google access, then sign in once for each level you want:

```sh
sudo /Library/ApprovalService/approval live on
sudo /Library/ApprovalService/approval signin gmail-read
```

The first sign-in asks for the account's email address and the client's ID and secret, and saves them where only root can read them. Add `--change-client` to enter them again. The sign-in is refused if a different account signs in, or if Google grants more or less access than the level needs.

| Level | Access | Google permission |
| --- | --- | --- |
| `gmail-read` | Read mail | `gmail.readonly` |
| `calendar-read` | Read calendars | `calendar.calendarlist.readonly`, `calendar.events.freebusy`, `calendar.events.readonly` |
| `drive-read` | Read files | `drive.readonly` |
| `drive-write` | Create and change files made by or shared with this app | `drive.file` |

Every level also asks for `openid` and `userinfo.email`, which are used to check that the right account signed in.

4. Copy the entries you need from `mcp.example.json` into your MCP client's settings. Leave out `protocolVersion` if your client does not have that setting.
5. Remove older Google connections, or agents can use those without asking.

Only one level can be open at a time. The longest access is 60 minutes. Root can set lower limits in `/private/var/db/approval-service/settings.json`.
