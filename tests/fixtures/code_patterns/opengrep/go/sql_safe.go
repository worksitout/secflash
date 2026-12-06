// Sample for sf-go-sql: must not be caught. Values sent apart from the text (? and $1), a
// prepared statement's values, a number or an id read out first, gorm conditions given as a
// struct or with placeholders, sqlx.In and squirrel building the text with placeholders, a sort
// column checked against the app's own list, gin's c.GetString (the app's own keys), a query
// builder that keeps the values apart and renders placeholders, and beego's field__operator.
package samples

import (
	"database/sql"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	sq "github.com/Masterminds/squirrel"
	"github.com/beego/beego/v2/client/orm"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"gorm.io/gorm"
)

var sdb *sql.DB
var sgorm *gorm.DB
var ssqlx *sqlx.DB

var sortable = map[string]bool{"name": true, "created_at": true}

func isAllowedColumn(name string) bool { return sortable[name] }

func SafeSearch(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	sdb.Query("SELECT id FROM users WHERE name = ?", name)
	sdb.QueryContext(r.Context(), "SELECT id FROM users WHERE name = $1", name)
	stmt, _ := sdb.Prepare("INSERT INTO searches(term) VALUES(?)")
	stmt.Exec(name)
	insert, _ := sdb.Prepare("INSERT INTO log(term) VALUES(?)")
	insert.Exec(name)
}

func SafeByID(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.FormValue("id"))
	if err != nil {
		return
	}
	sdb.Query(fmt.Sprintf("SELECT * FROM posts WHERE id = %d", id))
	key, err := uuid.Parse(r.FormValue("key"))
	if err != nil {
		return
	}
	sdb.Query("SELECT * FROM keys WHERE id = '" + key.String() + "'")
}

func SafeGorm(c *gin.Context) {
	name := c.Query("name")
	var users []User
	sgorm.Where("name = ?", name).Find(&users)
	sgorm.Where(&User{Name: name}).Find(&users)
	sgorm.Where(map[string]interface{}{"name": name}).Find(&users)
	sort := c.Query("sort")
	if isAllowedColumn(sort) {
		sgorm.Order(sort).Find(&users)
	}
	group := c.Query("group")
	if !sortable[group] {
		return
	}
	sgorm.Group(group).Find(&users)
	dir := c.Query("dir")
	if _, ok := sortable[dir]; !ok {
		return
	}
	sgorm.Order("name " + dir).Find(&users)
	owner := c.GetString("userID")
	sgorm.Where(fmt.Sprintf("owner = '%s'", owner)).Find(&users)
}

func SafeBuilders(c *gin.Context) {
	ids := c.QueryArray("id")
	query, args, err := sqlx.In("SELECT * FROM users WHERE id IN (?)", ids)
	if err != nil {
		return
	}
	var out []User
	ssqlx.Select(&out, ssqlx.Rebind(query), args...)
	text, params, _ := sq.Select("*").From("users").Where(sq.Eq{"name": c.Query("name")}).ToSql()
	sdb.Query(text, params...)
}

type entryQuery struct {
	conditions []string
	args       []any
}

func (e *entryQuery) WithStatus(status string) *entryQuery {
	e.args = append(e.args, status)
	e.conditions = append(e.conditions, "status = $"+strconv.Itoa(len(e.args)))
	return e
}

func (e *entryQuery) buildCondition() string {
	return strings.Join(e.conditions, " AND ")
}

func SafeEntries(w http.ResponseWriter, r *http.Request) {
	e := &entryQuery{}
	e.WithStatus(r.URL.Query().Get("status"))
	sdb.Query("SELECT * FROM entries WHERE "+e.buildCondition(), e.args...)
}

func (c *OrderController) Search() {
	field := c.GetString("field")
	cond := orm.NewCondition().And(field+"__icontains", c.GetString("q"))
	_ = cond
}
