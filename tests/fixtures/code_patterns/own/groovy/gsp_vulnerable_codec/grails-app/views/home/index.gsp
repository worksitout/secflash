<%-- Sample for own-groovy-gsp-xss with the expression codec off (Config.groovy): must be caught
     on the marked line. A plain ${} prints raw; a tag's attribute goes to the tag. --%>
<html>
<body>
  <g:if test="${params.q}">
    <p>You searched for ${params.q}</p> <%-- expect: own-groovy-gsp-xss --%>
  </g:if>
  <p>Signed in as <%= session.user?.name %></p>
</body>
</html>
