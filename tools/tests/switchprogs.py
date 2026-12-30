"""Invented C files for switchtruth.py. A program is BASE, some of FILES and a main that calls the entry NAME_run of each:
so any choice of them links. They have what shows a switch and what only seems to: callbacks with parameters they do not
use, functions with no local and no parameter, empty ones, files of one function, calls with one, two and three words of
arguments, `switch` with cases far apart, jumps that -O takes out, arguments that are floating, equal ends of code."""

BASE = '''
int b_count; int b_last; char b_line[40]; unsigned b_seed = 7;
int b_add(int a, int b) { return a + b; }
void b_note(int a) { b_last = a; b_count++; }
int b_mix(int a, int b, int c) { return a * b - c; }
void b_tick(void) { b_count++; }
int b_next(void) { b_seed = b_seed * 25173 + 13849; return b_seed >> 8; }
long b_wide(long a) { return a + b_count; }
int b_len(char *s) { int n = 0; while (*s++) n++; return n; }
void b_call(void (*f)(int, int), int a) { (*f)(a, b_count); }
'''
HEAD = '''
extern int b_count, b_last; extern char b_line[]; int b_add(int, int); void b_note(int); int b_mix(int, int, int); void b_tick(void);
int b_next(void); long b_wide(long); int b_len(char *); void b_call(void (*)(int, int), int);
'''

FILES = {
 # callbacks: a table of functions nobody calls by name, some of them empty, and a few functions without a frame under -k-
 'MENU': '''
int m_sel;
void m_none(int a, int b) { }
void m_idle(int a, int b) { b_tick(); }
void m_pick(int a, int b) { m_sel = b; }
void m_reset(void) { m_sel = 0; }
void m_step(void) { m_sel++; b_tick(); b_note(m_sel); }
void m_back(void) { if (m_sel) m_sel--; else m_sel = 9; }
void (*m_tab[4])(int, int) = { m_none, m_idle, m_pick, m_none };
int menu_run(void) { int i; m_reset(); for (i = 0; i < 4; i++) (*m_tab[i])(i, i + 1); m_step(); m_back(); return m_sel; }
''',
 # nothing but callbacks and an entry with a local: only frames that nothing uses
 'HOOKS': '''
void h_a(int a, int b) { }
void h_b(int a, int b) { b_note(3); }
int hooks_run(void) { int i, n = 0; for (i = 0; i < 3; i++) { b_call(h_a, i); b_call(h_b, i); n += i; } return n; }
''',
 # empty functions with and without parameters, called by name
 'STUBS': '''
void s_open(void) { }
void s_close(int h) { }
int s_zero(void) { return 0; }
int s_same(int a) { return a; }
int stubs_run(void) { s_open(); s_close(3); return s_zero() + s_same(4); }
''',
 'ONE': 'int one_run(void) { return b_count + 1; }\n',
 'TWO': 'int t_v; int t_get(void) { return t_v; }\nint two_run(void) { t_v = b_next(); return t_get(); }\n',
 'TINY': 'int tiny_run(int a) { return a * 3; }\n',
 'PAINT': '''
unsigned char p_buf[64]; int p_x, p_y;
void p_move(int x, int y) { p_x = x; p_y = y; }
void p_dot(int c) { p_buf[(p_y * 8 + p_x) & 63] = c; }
void p_row(int c) { int i; for (i = 0; i < 8; i++) { p_move(i, p_y); p_dot(c); } }
void p_clear(void) { int i; for (i = 0; i < 64; i++) p_buf[i] = 0; }
int p_sum(void) { int i, n = 0; for (i = 0; i < 64; i++) n += p_buf[i]; return n; }
int paint_run(void) { p_clear(); p_move(1, 2); p_row(5); return p_sum(); }
''',
 # cases far apart: a table searched without -G, compares with it
 'KEYS': '''
int k_mode, k_n;
int k_code(int c) { switch (c) { case 13: return 1; case 27: return 2; case 97: return 3; case 200: return 4; case 319: return 5; } return 0; }
int k_near(int c) { switch (c) { case 1: b_note(2); break; case 2: b_note(3); break; case 3: b_tick(); break; case 4: k_n--; break; case 5: k_n++; break; default: k_n = 0; } return k_n; }
void k_toggle(void) { k_mode = !k_mode; }
int k_wait(int n) { while (n-- > 0) { if (b_next() & 1) continue; if (k_mode) break; } return n; }
int keys_run(void) { int i; for (i = 0; i < 6; i++) k_near(k_code(i * 27)); k_toggle(); return k_wait(5); }
''',
 'TEXT': '''
char *x_name = "north"; static char x_sep[] = ", ";
int x_copy(char *d, char *s) { int n = 0; while ((*d++ = *s++) != 0) n++; return n; }
int x_find(char *s, int c) { int i; for (i = 0; s[i]; i++) if (s[i] == c) return i; return -1; }
void x_upper(char *s) { while (*s) { if (*s >= 'a' && *s <= 'z') *s -= 32; s++; } }
char *x_word(int k) { switch (k) { case 0: return "zero"; case 1: return "one"; case 2: return "two"; } return "many"; }
int text_run(void) { int n; n = x_copy(b_line, x_word(b_count)); x_upper(b_line); n += x_copy(b_line + n, x_sep); return x_find(x_name, 'r') + n + b_len("the end"); }
''',
 'WIDE': '''
long w_total; unsigned long w_bits;
void w_put(long v) { w_total += v; }
long w_get(void) { return w_total; }
long w_scale(long v, int n) { while (n--) v = b_wide(v) << 1; return v; }
int w_sign(long v) { if (v < 0) return -1; if (v > 0) return 1; return 0; }
void w_turn(void) { w_bits = (w_bits << 3) | (w_bits >> 29); }
int wide_run(void) { w_put(100L); w_put(w_scale(3L, 4)); w_turn(); return w_sign(w_get()); }
''',
 'REAL': '''
double r_v = 1.5;
double r_twice(double a) { return a + a; }
void r_set(int n) { r_v = r_twice((double) n); }
void r_show(void) { r_v = r_twice(r_v); }
int r_big(void) { return r_v > 10.0; }
int real_run(void) { r_set(b_count); r_show(); return r_big(); }
''',
 'LIST': '''
struct node { int key; struct node *next; }; struct node l_pool[10]; struct node *l_head; int l_used;
struct node *l_new(int k) { struct node *p; p = &l_pool[l_used++]; p->key = k; p->next = 0; return p; }
void l_push(int k) { struct node *p = l_new(k); p->next = l_head; l_head = p; }
struct node *l_find(int k) { struct node *p; for (p = l_head; p; p = p->next) if (p->key == k) return p; return 0; }
void l_free(void) { l_head = 0; l_used = 0; }
int l_count(void) { struct node *p; int n = 0; p = l_head; while (p) { n++; p = p->next; } return n; }
int list_run(void) { int i; l_free(); for (i = 0; i < 5; i++) l_push(i * i); if (l_find(9)) b_note(9); return l_count(); }
''',
 # nothing with a local or a parameter
 'BARE': '''
int e_a, e_b, e_c;
void e_one(void) { e_a = 1; }
void e_two(void) { e_b = e_a + 2; }
void e_all(void) { e_one(); e_two(); }
int e_sum(void) { return e_a + e_b + e_c; }
void e_swap(void) { e_c = e_a; e_a = e_b; e_b = e_c; }
int e_test(void) { if (e_a > e_b) return 1; if (e_a == e_c) { e_swap(); return 2; } return 0; }
int bare_run(void) { e_all(); e_swap(); return e_test() + e_sum(); }
''',
 # returns and loops whose jumps -O shortens, with no call that drops words
 'LOOPS': '''
int o_t[12];
int o_max(void) { int i, m = o_t[0]; for (i = 1; i < 12; i++) { if (o_t[i] > m) m = o_t[i]; } return m; }
int o_pos(int v) { int i; for (i = 0; i < 12; i++) { if (o_t[i] == v) return i; } return -1; }
void o_sort(void) { int i, j, t; for (i = 0; i < 11; i++) for (j = i + 1; j < 12; j++) if (o_t[j] < o_t[i]) { t = o_t[i]; o_t[i] = o_t[j]; o_t[j] = t; } }
int o_cls(int v) { if (v < 0) { return 1; } else { if (v == 0) { return 2; } else { return 3; } } }
void o_fill(void) { int i; i = 0; while (1) { if (i >= 12) break; o_t[i] = b_next(); i++; } }
int loops_run(void) { o_fill(); o_sort(); return o_max() > 3; }
''',
 'SHAPE': '''
struct box { int x, y, w, h; }; struct box g_b[3];
void g_set(struct box *b, int x, int y) { b->x = x; b->y = y; b->w = 10; b->h = 20; }
int g_area(struct box *b) { return b->w * b->h; }
int g_in(struct box *b, int x, int y) { return x >= b->x && y >= b->y && x < b->x + b->w && y < b->y + b->h; }
int g_hit(int x, int y) { int i; for (i = 0; i < 3; i++) if (g_in(&g_b[i], x, y)) return i; return -1; }
int shape_run(void) { int i; for (i = 0; i < 3; i++) g_set(&g_b[i], i * 5, i * 6); return g_hit(4, 4) + g_area(&g_b[1]); }
''',
 # shifts, products and stack adjustments
 'BITS': '''
unsigned i_v;
unsigned i_rot(unsigned v) { return (v << 5) | (v >> 11); }
int i_ones(unsigned v) { int n = 0; while (v) { n += v & 1; v >>= 1; } return n; }
void i_seed(void) { i_v = 0x1234; b_note(16); }
int i_pack(int a, int b) { return (a << 4) + b * 40; }
int bits_run(void) { i_seed(); i_v = i_rot(i_v); return b_add(i_ones(i_v), i_pack(2, 3)); }
''',
 'EVENT': '''
typedef int (*ev)(int, char *); int v_n;
static int v_skip(int k, char *s) { return 0; }
static int v_take(int k, char *s) { return b_len(s); }
static int v_grow(int k, char *s) { v_n += k; return 1; }
static int v_none(int k, char *s) { v_n = 0; return 1; }
ev v_tab[] = { v_skip, v_take, v_grow, v_none };
void v_zero(void) { v_n = 0; }
int v_send(int k, char *s) { return (*v_tab[k & 3])(k, s); }
int event_run(void) { v_zero(); return v_send(1, "key") + v_send(2, "move") + v_send(3, ""); }
''',
 'QUEUE': '''
int q_buf[16], q_in, q_out;
void q_put(int v) { q_buf[q_in] = v; q_in = (q_in + 1) & 15; }
int q_get(void) { int v; if (q_in == q_out) return -1; v = q_buf[q_out]; q_out = (q_out + 1) & 15; return v; }
int q_size(void) { return (q_in - q_out) & 15; }
void q_drop(void) { q_out = q_in; }
int queue_run(void) { q_drop(); q_put(4); q_put(b_mix(2, 3, 4)); q_put(b_add(1, 2)); while (q_size() > 1) q_get(); return q_get(); }
''',
 'CLOCK': '''
int c_h, c_m, c_s;
void c_set(int h, int m, int s) { c_h = h; c_m = m; c_s = s; }
void c_tick(void) { if (++c_s == 60) { c_s = 0; if (++c_m == 60) { c_m = 0; if (++c_h == 24) c_h = 0; } } }
int c_late(void) { return c_h > 20 || c_h < 6; }
long c_all(void) { return c_h * 3600L + c_m * 60 + c_s; }
int clock_run(void) { int i; c_set(23, 59, 50); for (i = 0; i < 20; i++) c_tick(); b_wide(c_all()); return c_late(); }
''',
 'PARSE': '''
char *a_p; int a_err; int a_expr(void);
int a_digit(void) { return *a_p >= '0' && *a_p <= '9'; }
int a_num(void) { int n = 0; while (a_digit()) n = n * 10 + *a_p++ - '0'; return n; }
int a_atom(void) { int n; if (*a_p == '(') { a_p++; n = a_expr(); if (*a_p == ')') a_p++; else a_err = 1; return n; } return a_num(); }
int a_term(void) { int n = a_atom(); while (*a_p == '*') { a_p++; n *= a_atom(); } return n; }
int a_expr(void) { int n = a_term(); for (;;) { if (*a_p == '+') { a_p++; n += a_term(); } else if (*a_p == '-') { a_p++; n -= a_term(); } else return n; } }
int parse_run(void) { a_p = "2*(3+4)-5"; a_err = 0; b_note(a_expr()); return a_err; }
''',
 # big frames: the stack check compares BP first
 'BLOCK': '''
int d_n;
int d_load(int k) { char buf[300]; int i; for (i = 0; i < 300; i++) buf[i] = i + k; return buf[k]; }
void d_none(void) { d_n = 0; }
int d_part(int k) { int t[4]; t[0] = k; t[1] = k + 1; t[2] = t[0] * t[1]; t[3] = b_add(t[2], 1); return t[3] - t[0]; }
int block_run(void) { d_none(); d_n = d_load(3); return d_part(d_n); }
''',
 # equal ends, which -O joins: with line numbers it does not where a jump with a label in front stands behind one of them
 'ENDS': '''
int j_hits, j_miss, j_total, j_mode;
void j_score(int a) { if (a > 3) { j_hits++; if (a > 5) b_note(a); } else { j_miss++; b_note(a); } b_last = 0; }
void j_kind(int k) { switch (k) { case 0: if (j_mode) b_tick(); break; case 1: j_miss = 2; b_tick(); break; case 2: j_mode = 3; if (j_hits) j_total++; break; default: j_mode = 0; j_total++; } j_total += 2; }
int j_level(int n) { if (n < 0) { j_mode = 1; if (j_hits) j_miss = 7; } else if (n < 9) { j_mode = 2; j_miss = 7; } else j_mode = 3; b_tick(); return j_mode; }
int j_plain(int n) { return n + j_total; }
int ends_run(void) { int i; for (i = 0; i < 4; i++) { j_score(i * 2); j_kind(i); } return j_level(b_count) + j_plain(1); }
''',
 # the same with locals and parameters, in registers and in the frame, and in loops
 'STEPS': '''
int n_t[8];
int n_walk(int a, int b) { int i, n = 0; for (i = 0; i < 8; i++) { if (n_t[i] == a) { if (b > 2) n += b; continue; } if (n_t[i] < 0) { n -= a; n += b; continue; } b++; } return n; }
int n_skip(char *s) { int n = 0; for (;;) { if (*s == 0) break; if (*s == '-') { if (n > 0) n--; } else if (*s != ' ') { n = n * 2; n--; } s++; } return n; }
void n_fill(int k) { int i, j; for (i = 0; i < 8; i++) { if (i & 1) { j = i + k; if (j > 4) b_note(j); } else { j = i - k; b_note(j); } n_t[i] = j; } }
int n_last(int a) { int i; for (i = 7; i >= 0; i--) if (n_t[i] == a) return i; return -1; }
int steps_run(void) { n_fill(3); return n_walk(3, 2) + n_skip("a -b") + n_last(-3); }
''',
 # equal ends that are joined with line numbers too: of returns, and where nothing parts the end from its jump
 'BACKS': '''
int y_state, y_sum;
int y_open(int a) { if (a < 0) { b_note(1); return 0; } if (a > 90) { b_note(2); return 0; } y_state = a; return 1; }
int y_pick(int a, int b) { if (a == 1) return b_add(b, 1); if (a == 2) return b_add(b, 2); return b_add(b, 9); }
void y_step(int a) { if (a) { y_state = 4; b_tick(); y_sum++; } else { b_note(5); y_sum++; } b_last = 1; }
int backs_run(void) { y_step(b_last); return y_open(b_count) + y_pick(2, 3) + y_sum; }
''',
 # one function whose ends show line numbers, among some that have none
 'PORT': '''
int u_in, u_out, u_err; char u_buf[16];
void u_reset(void) { u_in = u_out = 0; u_err = 0; }
int u_ready(void) { return u_in != u_out; }
void u_put(int c) { u_buf[u_in & 15] = c; u_in++; }
int u_get(void) { int c; if (!u_ready()) return -1; c = u_buf[u_out & 15]; u_out++; return c; }
void u_send(int c, int how) { if (how) { u_put(c); if (c == 10) u_put(13); } else { u_err = 0; u_put(13); } b_tick(); }
int port_run(void) { u_reset(); u_send(65, b_count); u_send(66, 0); return u_get() + u_get(); }
''',
 # ends that are apart without line numbers: two variables in one place, a number written in two ways, the arms of a ?:
 'FORMS': '''
int z_x, z_c; unsigned z_u;
int z_two(int d) { int r; if (d > 1) { int p[2]; p[0] = d; p[1] = 4; r = p[0] * d; if (r) p[1]++; z_x = p[1]; } else { int q[2]; q[0] = 2; q[1] = d; r = q[0] - d; z_c = q[1]; } return r; }
void z_sign(int a) { if (a) { z_c = 2; z_u = -1; } else { b_tick(); z_u = 65535U; } z_x = a; }
void z_arms(int a) { a ? b_note(1) : b_note(2); z_x = a > 2 ? b_mix(a, 1, 2) : b_mix(1, a, 2); }
int z_scan(char *s) { int k = 0; if (!s) goto bad; while (*s) { if (*s == '#') { k++; } else if (*s == '%') { k += 2; } s++; } return k; bad: z_c = 9; return -1; }
int forms_run(void) { z_sign(z_x); z_arms(z_c); return z_scan("a#b%") + z_two(3); }
''',
}


ENDED = ('ENDS', 'STEPS', 'BACKS', 'PORT', 'FORMS')               # those about equal ends: three of them in each program


def main(names):
    """the C of the main that calls every file's entry"""
    return HEAD + ''.join(f'int {n.lower()}_run({"int" if n == "TINY" else "void"});\n' for n in names) + 'int main(void) { int n = 0;\n' + ''.join(f'  n += {n.lower()}_run({"n" if n == "TINY" else ""});\n' for n in names) + '  return n; }\n'
