<%-- Sample for own-groovy-gsp-xss, -xss-value and -xss-dom: must be caught on the marked lines.
     Request data printed raw (read here, or filled by TaskController's search), a stored field
     printed raw (a note), and the page's script writing the address bar into the page. --%>
<html>
<body>
  <p>Results for: ${raw(query)}</p> <%-- expect: own-groovy-gsp-xss --%>
  <p>Sorted by ${raw(params.sort)}</p> <%-- expect: own-groovy-gsp-xss --%>
  <g:each in="${tasks}" var="task">
    <div>${raw(task.notes)}</div> <%-- expect: own-groovy-gsp-xss-value --%>
  </g:each>
  <script>
    var tab = location.hash.substring(1);
    $('#title').html("Tab " + tab); // expect: own-groovy-gsp-xss-dom
  </script>
</body>
</html>
