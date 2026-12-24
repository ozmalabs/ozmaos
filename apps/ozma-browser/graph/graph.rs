use std::io::{self, Read};

const JS: &str = "9771263a74981476244c6a5d63462daeb0589cf66aa5c9a8b8c214bd7645b55f";
const HOME: &str = "f292e8e0821e053b354351fcfec94529403199a38cd3a4764bef66009fd4d9ce";

struct Node<'a> {
    kind: &'a str,
    line: usize,
    children: Vec<usize>,
}

#[derive(Default)]
struct Graph {
    nodes: Vec<String>,
    edges: Vec<String>,
    sites: Vec<usize>,
}

impl Graph {
    fn add(&mut self, id: usize, kind: &str, line: usize, parent: usize, edge: &str) {
        self.nodes.push(format!(r#"[{id},"{kind}",{line}]"#));
        self.edges.push(format!(r#"[{parent},"{edge}",{id}]"#));
    }

    // The reviewed body consists solely of guard returns and a final return.
    fn body(&mut self, tree: &[Node], block: usize, function: usize) {
        let mut parent = function;
        let mut edge = "entry";
        for &id in &tree[block].children {
            let node = &tree[id];
            let ret = match node.kind {
                "if_statement" => {
                    let &[condition, yes] = node.children.as_slice() else {
                        panic!()
                    };
                    let and = tree[condition].children[0];
                    assert_eq!(tree[and].kind, "and");
                    let &[left, right] = tree[and].children.as_slice() else {
                        panic!()
                    };
                    assert_eq!((tree[left].kind, tree[right].kind), ("ge", "lt"));
                    self.add(id, "if", node.line, parent, edge);
                    self.add(left, "ge", tree[left].line, id, "test");
                    self.add(right, "lt", tree[right].line, left, "true");
                    parent = id;
                    edge = "true";
                    yes
                }
                "return_statement" => id,
                _ => panic!(),
            };
            assert_eq!(tree[ret].kind, "return_statement");
            self.add(ret, "return", tree[ret].line, parent, edge);
            let literal = tree[ret].children[0];
            assert_eq!(tree[literal].kind, "string");
            self.add(literal, "string", tree[literal].line, ret, "value");
            self.sites.push(literal);
            edge = "false";
        }
    }
}

fn main() {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input).unwrap();
    let mut lines = input.lines();
    let header: Vec<_> = lines.next().unwrap().split_whitespace().collect();
    let &[js, home, profile, count] = header.as_slice() else {
        panic!()
    };
    if js != JS || home != HOME || (profile != "-" && profile != JS) {
        std::process::exit(1);
    }
    let elements: usize = count.parse().unwrap();
    let joined = if profile == "-" { "null" } else { "true" };
    let mut tree: Vec<Node> = Vec::new();
    let mut stack: Vec<usize> = Vec::new();
    for row in lines {
        let mut fields = row.split_whitespace();
        let depth = fields.next().unwrap().parse().unwrap();
        let kind = fields.next().unwrap();
        let line = fields.next().unwrap().parse().unwrap();
        let id = tree.len();
        assert!(depth <= stack.len());
        stack.truncate(depth);
        if let Some(&parent) = stack.last() {
            tree[parent].children.push(id);
        }
        tree.push(Node {
            kind,
            line,
            children: vec![],
        });
        stack.push(id);
    }
    assert_eq!(tree[0].kind, "program");
    let &[function, reference] = tree[0].children.as_slice() else {
        panic!()
    };
    assert_eq!(tree[function].kind, "function_declaration");
    assert_eq!(tree[reference].kind, "expression_statement");
    let block = *tree[function].children.last().unwrap();
    assert_eq!(tree[block].kind, "statement_block");
    let mut graph = Graph::default();
    graph.nodes.push(r#"[0,"program",1]"#.into());
    graph.add(function, "function", tree[function].line, 0, "declares");
    graph.sites.push(function);
    graph.body(&tree, block, function);
    graph.add(
        reference,
        "reference",
        tree[reference].line,
        0,
        "expression",
    );
    graph
        .edges
        .push(format!(r#"[{reference},"references",{function}]"#));
    println!(
        r#"{{"schema":1,"source_sha256":"{JS}","profile_matched":{joined},"home":{{"sha256":"{HOME}","elements":{elements},"scripts":0}},"nodes":[{}],"edges":[{}],"potential_allocation_sites":{:?}}}"#,
        graph.nodes.join(","),
        graph.edges.join(","),
        graph.sites
    );
}
