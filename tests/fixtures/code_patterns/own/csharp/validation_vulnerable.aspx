<%@ Page Language="C#" AutoEventWireup="true" ValidateRequest="false" CodeBehind="Comment.aspx.cs" Inherits="Shop.Comment" %> <%-- expect: own-cs-validation-off --%>
<%-- Sample for the Web Forms rule: the page switches request validation off. --%>
<html>
<body>
  <p>Hello <%= Request.QueryString["name"] %></p> <%-- expect: own-cs-xss --%>
  <form id="form1" runat="server">
    <asp:TextBox ID="Body" runat="server" TextMode="MultiLine" />
    <asp:Button ID="Send" runat="server" Text="Send" />
  </form>
</body>
</html>
