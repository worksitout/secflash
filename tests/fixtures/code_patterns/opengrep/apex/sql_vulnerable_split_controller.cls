// Two-file sample for sf-apex-sql, first file: a Lightning controller hands the text to the
// service class in sql_vulnerable_split_service.cls, where the finding is expected.
public with sharing class ContactController {
    @AuraEnabled
    public static List<Contact> byEmail(String email) {
        return ContactService.findByEmail(email);
    }
}
