// Careful sample for sf-apex-redirect: a page of the app's own, or a record id read out first.
public with sharing class SaveController {
    public PageReference save() {
        PageReference target = Page.Home;
        target.setRedirect(true);
        return target;
    }

    public PageReference open() {
        Id recordId = Id.valueOf(ApexPages.currentPage().getParameters().get('id'));
        return new PageReference('/' + recordId);
    }
}
