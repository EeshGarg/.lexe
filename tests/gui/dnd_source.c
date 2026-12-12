/* A stand-in for a file manager, used by scripts/gui-smoke.sh to prove that
 * DROPPING a .lexe on lexe-ui opens the installer. One button at the top-left
 * of the screen offers text/uri-list for the file named on the command line —
 * exactly what Nautilus, Dolphin or Thunar offer when a file is dragged.
 *
 * Kept out of the build: the smoke test compiles it on demand with the same
 * GTK the GUIs use, so it never ships and never needs maintaining as a target.
 */
#include <gtk/gtk.h>

static gchar* file_uri = NULL;

static void on_drag_data_get(GtkWidget* widget, GdkDragContext* context,
                             GtkSelectionData* data, guint info, guint time,
                             gpointer user) {
    (void)widget; (void)context; (void)info; (void)time; (void)user;
    gchar* uris[] = {file_uri, NULL};
    gtk_selection_data_set_uris(data, uris);
}

int main(int argc, char** argv) {
    gtk_init(&argc, &argv);
    if (argc != 2) return 2;
    file_uri = g_filename_to_uri(argv[1], NULL, NULL);
    if (file_uri == NULL) return 2;
    GtkWidget* window = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    gtk_window_set_title(GTK_WINDOW(window), "lexe-dnd-source");
    gtk_window_move(GTK_WINDOW(window), 0, 0);
    gtk_window_set_default_size(GTK_WINDOW(window), 200, 200);
    GtkWidget* button = gtk_button_new_with_label("drag me");
    GtkTargetEntry targets[] = {{(gchar*)"text/uri-list", 0, 0}};
    gtk_drag_source_set(button, GDK_BUTTON1_MASK, targets, 1, GDK_ACTION_COPY);
    g_signal_connect(button, "drag-data-get", G_CALLBACK(on_drag_data_get), NULL);
    gtk_container_add(GTK_CONTAINER(window), button);
    g_signal_connect(window, "destroy", G_CALLBACK(gtk_main_quit), NULL);
    gtk_widget_show_all(window);
    gtk_main();
    return 0;
}
