# Pictures for explaining the graphs

All four show the same real function, `devign_11714`, taken from `../graphs/shards/`. It is labelled vulnerable: it checks `> 8` where it should check `>= 8`.

Show them in this order.

| Picture | What to say |
|---|---|
| `1_code_to_graph.png` | "We turn code into a diagram of what happens after what." |
| `2_three_kinds_of_arrows.png` | "The same boxes are linked in different ways: order, conditions, and where values come from." |
| `3_syntax_tree_of_the_if.png` | "Each line is also broken into its smallest parts." |
| `4_full_graph.png` | "Put together, this is what the model reads. Even a 9-line function gives 33 nodes and 113 arrows." |

Pictures 1 and 2 are simplified to one box per line. Picture 4 shows every node and arrow that is stored.

Do not claim the model has found this bug. No model has been trained yet.
