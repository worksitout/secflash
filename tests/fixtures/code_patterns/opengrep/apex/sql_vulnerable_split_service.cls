// Two-file sample for sf-apex-sql, second file: the e-mail address from the controller in
// sql_vulnerable_split_controller.cls is pasted into SOQL here.
public with sharing class ContactService {
    public static List<Contact> findByEmail(String email) {
        return Database.query('SELECT Id FROM Contact WHERE Email = \'' + email + '\''); // expect: sf-apex-sql
    }
}
