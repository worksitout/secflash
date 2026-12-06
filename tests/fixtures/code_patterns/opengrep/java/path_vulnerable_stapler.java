// A Jenkins plugin's web methods (Stapler): a form check, a file download and a login that hand
// the request's values to a file path, a redirect, an outgoing address and a form message as HTML.
package io.jenkins.plugins.sample;

import hudson.FilePath;
import hudson.util.FormValidation;
import java.io.File;
import java.net.URL;
import jenkins.model.Jenkins;
import org.kohsuke.stapler.Header;
import org.kohsuke.stapler.HttpResponse;
import org.kohsuke.stapler.HttpResponses;
import org.kohsuke.stapler.QueryParameter;
import org.kohsuke.stapler.StaplerRequest2;
import org.kohsuke.stapler.StaplerResponse2;

public class SamplePlugin {
    public FormValidation doCheckIcon(@QueryParameter String value) throws Exception {
        FilePath icon = Jenkins.get().getRootPath().child(value);  // expect: sf-java-path
        return icon.exists() ? FormValidation.ok() : FormValidation.error("missing");
    }

    public void doDownload(StaplerRequest2 req, StaplerResponse2 rsp) throws Exception {
        String name = req.getRestOfPath();
        File report = new File(Jenkins.get().getRootDir(), name);  // expect: sf-java-path
        rsp.serveFile(req, report.toURI().toURL());
    }

    public HttpResponse doFinishLogin(@Header("Referer") String referer) {
        return HttpResponses.redirectTo(referer);  // expect: sf-java-redirect
    }

    public FormValidation doTestConnection(@QueryParameter String url) throws Exception {
        new URL(url).openStream().close();  // expect: sf-java-ssrf
        return FormValidation.okWithMarkup("Connected to <b>" + url + "</b>");  // expect: sf-java-xss
    }

    public Object getDynamic(String token, StaplerRequest2 req, StaplerResponse2 rsp) {
        return new File("/var/lib/jenkins/sample", token);  // expect: sf-java-path
    }
}
