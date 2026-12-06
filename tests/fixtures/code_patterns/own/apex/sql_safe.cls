// Careful sample for own-apex-sql: page inputs bound as :values, escaped inside quotes, chosen
// from a fixed list; a property only the class sets.
public with sharing class ContactListController {
    public String term { get; set; }
    public String sortOrder { get; set; }
    public String objectName { get; private set; }
    public List<SObject> rows { get; private set; }

    public PageReference find() {
        String like = '%' + term + '%';
        rows = Database.query('SELECT Id, Name FROM Contact WHERE Name LIKE :like');
        return null;
    }

    public PageReference exact() {
        rows = Database.query('SELECT Id FROM Contact WHERE Name = \'' + String.escapeSingleQuotes(term) + '\'');
        return null;
    }

    public PageReference sortList() {
        String direction = sortOrder == 'DESC' ? 'DESC' : 'ASC';
        rows = Database.query('SELECT Id, Name FROM Contact ORDER BY Name ' + direction);
        return null;
    }

    public PageReference console() {
        rows = Database.query(this.term, AccessLevel.USER_MODE);
        return null;
    }

    public PageReference all() {
        objectName = 'Contact';
        rows = Database.query('SELECT Id FROM ' + objectName);
        return null;
    }
}
