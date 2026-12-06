// Sample for sf-apex-sql (an invocable method a flow calls): the texts the flow hands over are
// pasted into SOQL.
public with sharing class FindContactsAction {
    @InvocableMethod(label='Find contacts by city')
    public static List<List<Contact>> find(List<String> cities) {
        String soql = 'SELECT Id, Name FROM Contact WHERE MailingCity = \'' + cities[0] + '\'';
        return new List<List<Contact>>{ Database.query(soql) }; // expect: sf-apex-sql
    }
}
