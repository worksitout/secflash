<%-- Sample for own-groovy-gsp-xss: must not be caught. The default html codec escapes ${},
     markup the app made itself printed raw, raw() shown as text, and the address bar escaped. --%>
<html>
<body>
  <p>Results for: ${query}</p>
  <section>${raw(introHtml)}</section>
  <pre>${'${raw(task.notes)}'}</pre>
  <a href="${raw(createLink(action: 'show', params: [id: task?.id]))}">Show</a>
  <script>
    var tab = location.hash.substring(1);
    $('#title').text("Tab " + tab);
    $('#crumb').html("Tab " + encodeURIComponent(tab));
  </script>
</body>
</html>
