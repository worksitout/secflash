// Sample for sf-apex-redirect (Visualforce controllers): must be caught on the marked lines. The
// page to send the visitor to comes from the URL.
public with sharing class SaveController {
    public PageReference save() {
        String next = ApexPages.currentPage().getParameters().get('retURL');
        PageReference target = new PageReference(next); // expect: sf-apex-redirect
        target.setRedirect(true);
        return target;
    }

    public PageReference cancel() {
        return new PageReference(System.currentPageReference().getParameters().get('cancelURL')); // expect: sf-apex-redirect
    }
}
