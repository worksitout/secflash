// The project's own access helper the careful own-apex-crud sample calls: it wraps the
// platform's object checks.
public with sharing class crud_safe_access {
    public static Boolean canRead(SObjectType objectType) {
        return objectType.getDescribe().isAccessible();
    }
}
