// The Jenkins plugin's web methods done carefully: the file name is checked to stay a plain name,
// the redirect goes to a path of the site, the form message escapes its text, and the request
// object itself is not outside data.
package io.jenkins.plugins.sample;

import hudson.FilePath;
import hudson.Util;
import hudson.util.FormValidation;
import java.io.File;
import jenkins.model.Jenkins;
import org.kohsuke.stapler.HttpResponse;
import org.kohsuke.stapler.HttpResponses;
import org.kohsuke.stapler.QueryParameter;
import org.kohsuke.stapler.StaplerRequest2;
import org.kohsuke.stapler.verb.POST;

public class SafePlugin {
    public FormValidation doCheckIcon(@QueryParameter String value) {
        return FormValidation.error("No icon named " + value);
    }

    public HttpResponse doFinishLogin(@QueryParameter String from) {
        return HttpResponses.redirectTo("/manage/" + Util.rawEncode("plugins"));
    }

    @POST
    public void doSave(StaplerRequest2 req) throws Exception {
        File config = new File(Jenkins.get().getRootDir(), req.getContextPath().isEmpty() ? "a.xml" : "b.xml");
        config.delete();
    }

    public FilePath doLog(@QueryParameter int number) {
        return Jenkins.get().getRootPath().child("logs").child(String.valueOf(number));
    }
}
