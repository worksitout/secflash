// Sample for own-apex-sql: must be caught on the marked lines. A Visualforce controller whose
// properties the page's form sets: a sort order and a search term pasted into the query text, an
// escaped filter pasted outside quotes, and a whole query from the page.
public with sharing class ContactSearchController {
    public String sortOrder { get; set; }
    public String term { get; set; }
    public String filter { get; set; }
    public String soql { get; set; }
    public List<SObject> rows { get; private set; }

    public PageReference sortList() {
        String q = 'SELECT Id, Name FROM Contact ORDER BY Name ' + sortOrder;
        rows = Database.query(q); // expect: own-apex-sql
        return null;
    }

    public PageReference find() {
        List<List<SObject>> found = Search.query('FIND {' + this.term + '} RETURNING Contact(Name)'); // expect: own-apex-sql
        rows = found[0];
        return null;
    }

    public PageReference filtered() {
        rows = Database.query('SELECT Id FROM Contact WHERE ' + String.escapeSingleQuotes(filter)); // expect: own-apex-sql
        return null;
    }

    public PageReference run() {
        rows = Database.query(this.soql); // expect: own-apex-sql
        return null;
    }
}
