/*
 * ════════════════════════════════════════════════════════════════════════════════
 *  NetSieve — Protocol Dissector Stack
 * ════════════════════════════════════════════════════════════════════════════════
 *  LIFO stack of parsed protocol layers, backed by an inline object pool
 *  of NS_MAX_LAYER_DEPTH nodes.  Zero malloc — the pool is embedded directly
 *  in the ns_dissector_stack struct.
 */

#define _POSIX_C_SOURCE 200809L

#include "netsieve.h"
#include <string.h>

/* ══════════════════════════════════════════════════════════════════════════════
 *  Stack Initialization
 * ══════════════════════════════════════════════════════════════════════════════ */

/*
 * ns_stack_init — Thread the inline pool nodes into a free list and
 *                 set the stack to empty.
 */
void ns_stack_init(ns_dissector_stack *stack)
{
    stack->top   = NULL;
    stack->depth = 0;

    /* Thread inline pool nodes onto free list */
    stack->pool.free_head  = NULL;
    stack->pool.free_count = NS_MAX_LAYER_DEPTH;

    for (int i = 0; i < NS_MAX_LAYER_DEPTH; i++) {
        memset(&stack->pool.nodes[i], 0, sizeof(ns_stack_node));
        stack->pool.nodes[i].next = stack->pool.free_head;
        stack->pool.free_head     = &stack->pool.nodes[i];
    }
}

/*
 * ns_stack_reset — Pop all layers and return nodes to the inline pool.
 *                  Called between packets to reuse the same stack.
 */
void ns_stack_reset(ns_dissector_stack *stack)
{
    while (stack->top) {
        ns_stack_node *node = stack->top;
        stack->top = node->next;

        /* Return to inline pool */
        memset(&node->layer, 0, sizeof(ns_layer_data));
        node->next            = stack->pool.free_head;
        stack->pool.free_head = node;
        stack->pool.free_count++;
    }
    stack->depth = 0;
}

/* ══════════════════════════════════════════════════════════════════════════════
 *  Stack Operations
 * ══════════════════════════════════════════════════════════════════════════════ */

/*
 * ns_stack_push — Push a parsed layer onto the top of the stack.
 *
 * Acquires a node from the inline pool.  Returns false if the pool
 * is exhausted (more layers than NS_MAX_LAYER_DEPTH).
 */
bool ns_stack_push(ns_dissector_stack *stack, const ns_layer_data *layer)
{
    if (!stack->pool.free_head) {
        return false;   /* Pool exhausted — too many layers */
    }

    /* Acquire from inline pool */
    ns_stack_node *node = stack->pool.free_head;
    stack->pool.free_head = node->next;
    stack->pool.free_count--;

    /* Populate and push */
    node->layer = *layer;
    node->next  = stack->top;
    stack->top  = node;
    stack->depth++;

    return true;
}

/*
 * ns_stack_pop — Pop the top layer into *out.
 *
 * Returns the node to the inline pool.  Returns false if empty.
 */
bool ns_stack_pop(ns_dissector_stack *stack, ns_layer_data *out)
{
    if (!stack->top) {
        return false;
    }

    ns_stack_node *node = stack->top;
    stack->top = node->next;
    stack->depth--;

    if (out) {
        *out = node->layer;
    }

    /* Return to inline pool */
    memset(&node->layer, 0, sizeof(ns_layer_data));
    node->next            = stack->pool.free_head;
    stack->pool.free_head = node;
    stack->pool.free_count++;

    return true;
}

/*
 * ns_stack_peek — Read the top layer without removing it.
 *
 * Returns NULL if the stack is empty.
 */
const ns_layer_data *ns_stack_peek(const ns_dissector_stack *stack)
{
    if (!stack->top) {
        return NULL;
    }
    return &stack->top->layer;
}
