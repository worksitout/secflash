<%@ Page Language="C#" AutoEventWireup="true" ValidateRequest="true" CodeBehind="Comment.aspx.cs" Inherits="Shop.Comment" %>
<%-- Careful version: request validation stays on. --%>
<html>
<body>
  <p>Hello <%: Request.QueryString["name"] %></p>
  <p>Hello <%= Server.HtmlEncode(Request.QueryString["name"]) %></p>
  <%-- <%= Request.QueryString["name"] %> was the old line. --%>
  <form id="form1" runat="server">
    <asp:TextBox ID="Body" runat="server" TextMode="MultiLine" />
    <asp:Button ID="Send" runat="server" Text="Send" />
  </form>
</body>
</html>
