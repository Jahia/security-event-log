package org.jahia.community.securityeventlog.sink;

import java.time.LocalDate;

/** The rotated files that a cleanup deleted: how many, why, and the days that they held. Immutable. */
final class DeletedFiles {

    static final DeletedFiles NONE = new DeletedFiles(0, 0, null, null);

    private final int byAge;
    private final int bySize;
    private final LocalDate oldestDay;
    private final LocalDate newestDay;

    private DeletedFiles(int byAge, int bySize, LocalDate oldestDay, LocalDate newestDay) {
        this.byAge = byAge;
        this.bySize = bySize;
        this.oldestDay = oldestDay;
        this.newestDay = newestDay;
    }

    /** @return these files and one more, of that day, that was older than the retention */
    DeletedFiles plusOneByAge(LocalDate day) {
        return new DeletedFiles(byAge + 1, bySize, oldest(day), newest(day));
    }

    /** @return these files and one more, of that day, that was over the limit of the total size */
    DeletedFiles plusOneBySize(LocalDate day) {
        return new DeletedFiles(byAge, bySize + 1, oldest(day), newest(day));
    }

    private LocalDate oldest(LocalDate day) {
        return oldestDay == null || day.isBefore(oldestDay) ? day : oldestDay;
    }

    private LocalDate newest(LocalDate day) {
        return newestDay == null || day.isAfter(newestDay) ? day : newestDay;
    }

    int count() {
        return byAge + bySize;
    }

    int getByAge() {
        return byAge;
    }

    int getBySize() {
        return bySize;
    }

    /** @return the first day that the files held, or null when there is no file */
    LocalDate getOldestDay() {
        return oldestDay;
    }

    /** @return the last day that the files held, or null when there is no file */
    LocalDate getNewestDay() {
        return newestDay;
    }
}
