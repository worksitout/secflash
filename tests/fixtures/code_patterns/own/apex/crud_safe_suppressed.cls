// Careful sample for own-apex-crud: the helper's object access is marked as decided with
// @SuppressWarnings('PMD.ApexCRUDViolation').
public with sharing class ClassBrowser {
    @AuraEnabled(cacheable=true)
    public static List<List<SObject>> classes() {
        return findClasses();
    }

    @SuppressWarnings('PMD.ApexCRUDViolation')
    private static List<List<SObject>> findClasses() {
        return [FIND 'Controller' IN ALL FIELDS RETURNING ApexClass(Name, Body)];
    }
}
